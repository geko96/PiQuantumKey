//! FIDO2 authenticator firmware for the Raspberry Pi Pico 2 / Pico 2 W.
//!
//! USB HID (CTAPHID) transport, credentials stored in the on-board flash,
//! user presence through the BOOTSEL button, randomness from the RP2350 TRNG.
#![no_std]
#![no_main]

extern crate alloc;

mod bootsel;
mod identity;

use alloc::vec::Vec;
use core::ops::Range;

use embassy_executor::Spawner;
use embassy_futures::join::join;
use embassy_futures::select::{select, Either};
use embassy_rp::flash::{Async, Flash};
use embassy_rp::peripherals::{BOOTSEL, DMA_CH0, FLASH, TRNG, USB};
use embassy_rp::trng::Trng;
use embassy_rp::usb::Driver;
use embassy_rp::{bind_interrupts, Peri};
use embassy_time::{Duration, Instant, Timer};
use embassy_usb::class::hid::{
    Config as HidConfig, HidBootProtocol, HidReader, HidReaderWriter, HidSubclass, HidWriter,
    State,
};
use embassy_usb::Builder;
use embedded_alloc::LlffHeap as Heap;
use fido_core::ctaphid::{self, Assembler, Rx, PACKET_SIZE};
use rand_chacha::rand_core::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use fido_core::{Authenticator, Platform, StoreError, UserPresence};
use sequential_storage::cache::key_pointers::ArrayKeyPointers;
use sequential_storage::cache::page_pointers::ArrayPagePointers;
use sequential_storage::cache::page_states::ArrayPageStates;
use sequential_storage::cache::Cache;
use sequential_storage::map::{MapConfig, MapStorage};

#[global_allocator]
static HEAP: Heap = Heap::empty();
const HEAP_SIZE: usize = 96 * 1024;

const FLASH_SIZE: usize = 4 * 1024 * 1024;
/// Flash region (offsets from the start of flash) holding the credentials.
/// Must match the space left free in memory.x.
const STORAGE_RANGE: Range<u32> = 0x38_0000..0x40_0000;
/// Largest persistent record plus key and alignment.
const RECORD_BUF: usize = 1024;

/// How long the user has to press the button.
const PRESENCE_TIMEOUT: Duration = Duration::from_secs(30);

bind_interrupts!(struct Irqs {
    USBCTRL_IRQ => embassy_rp::usb::InterruptHandler<USB>;
    TRNG_IRQ => embassy_rp::trng::InterruptHandler<TRNG>;
    DMA_IRQ_0 => embassy_rp::dma::InterruptHandler<DMA_CH0>;
});

/// FIDO HID report descriptor: 64-byte input and output reports.
const REPORT_DESCRIPTOR: &[u8] = &[
    0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance)
    0x09, 0x01, // Usage (CTAPHID)
    0xA1, 0x01, // Collection (Application)
    0x09, 0x20, //   Usage (Data In)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8)
    0x95, 0x40, //   Report Count (64)
    0x81, 0x02, //   Input (Data, Variable, Absolute)
    0x09, 0x21, //   Usage (Data Out)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8)
    0x95, 0x40, //   Report Count (64)
    0x91, 0x02, //   Output (Data, Variable, Absolute)
    0xC0, // End Collection
];

type UsbDriver = Driver<'static, USB>;
/// Number of 4 KiB flash pages in `STORAGE_RANGE`.
const STORAGE_PAGES: usize = 128;
/// Keys whose flash location is cached in RAM.
const CACHED_KEYS: usize = 80;
type StorageCache = Cache<
    ArrayPageStates<STORAGE_PAGES>,
    ArrayPagePointers<STORAGE_PAGES>,
    ArrayKeyPointers<u16, CACHED_KEYS>,
    u16,
>;
type Storage = MapStorage<u16, Flash<'static, FLASH, Async, FLASH_SIZE>, StorageCache>;

/// Hardware services handed to the authenticator core.
struct Hardware {
    reader: HidReader<'static, UsbDriver, PACKET_SIZE>,
    writer: HidWriter<'static, UsbDriver, PACKET_SIZE>,
    /// ChaCha20 DRBG seeded from the TRNG at boot.
    rng: ChaCha20Rng,
    storage: Storage,
    bootsel: Peri<'static, BOOTSEL>,
    /// Channel of the request being processed (for keep-alives).
    cid: u32,
}

impl Hardware {
    async fn send(&mut self, cid: u32, cmd: u8, data: &[u8]) {
        for pkt in ctaphid::fragments(cid, cmd, data) {
            if self.writer.write(&pkt).await.is_err() {
                break;
            }
        }
    }

    fn button_pressed(&mut self) -> bool {
        bootsel::is_pressed(self.bootsel.reborrow())
    }
}

impl Platform for Hardware {
    fn fill_random(&mut self, buf: &mut [u8]) {
        self.rng.fill_bytes(buf);
    }

    fn now_ms(&self) -> u64 {
        Instant::now().as_millis()
    }

    async fn user_presence(&mut self) -> UserPresence {
        let deadline = Instant::now() + PRESENCE_TIMEOUT;
        let mut next_keepalive = Instant::now();
        // A press only counts after the button has been seen released, so a
        // stuck or held button cannot approve requests.
        let mut armed = false;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return UserPresence::Timeout;
            }
            if now >= next_keepalive {
                next_keepalive = now + Duration::from_millis(100);
                self.send(self.cid, ctaphid::CMD_KEEPALIVE, &[ctaphid::KEEPALIVE_UPNEEDED]).await;
            }
            let pressed = self.button_pressed();
            if !pressed {
                armed = true;
            } else if armed {
                // Debounce
                Timer::after_millis(20).await;
                if self.button_pressed() {
                    return UserPresence::Present;
                }
            }
            // Watch the bus for CTAPHID_CANCEL while waiting.
            let mut pkt = [0u8; PACKET_SIZE];
            if let Either::First(Ok(_)) =
                select(self.reader.read(&mut pkt), Timer::after_millis(20)).await
            {
                let cid = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
                if pkt[4] & 0x80 != 0 {
                    let cmd = pkt[4] & 0x7F;
                    if cid == self.cid && cmd == ctaphid::CMD_CANCEL {
                        return UserPresence::Cancelled;
                    }
                    if cid != self.cid {
                        self.send(cid, ctaphid::CMD_ERROR, &[ctaphid::ERR_CHANNEL_BUSY]).await;
                    }
                }
            }
        }
    }

    async fn load(&mut self, key: u16) -> Option<Vec<u8>> {
        let mut buf = [0u8; RECORD_BUF];
        match self.storage.fetch_item::<&[u8]>(&mut buf, &key).await {
            Ok(Some(v)) => Some(v.to_vec()),
            _ => None,
        }
    }

    async fn save(&mut self, key: u16, data: &[u8]) -> Result<(), StoreError> {
        let mut buf = [0u8; RECORD_BUF];
        self.storage.store_item(&mut buf, &key, &data).await.map_err(|_| StoreError)
    }

    async fn remove(&mut self, key: u16) -> Result<(), StoreError> {
        let mut buf = [0u8; RECORD_BUF];
        self.storage.remove_item(&mut buf, &key).await.map_err(|_| StoreError)
    }
}

#[embassy_executor::main]
async fn main(_spawner: Spawner) {
    {
        use core::mem::MaybeUninit;
        use core::ptr::addr_of_mut;
        static mut HEAP_MEM: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];
        // SAFETY: called once, before any allocation.
        unsafe { HEAP.init(addr_of_mut!(HEAP_MEM) as usize, HEAP_SIZE) }
    }

    let p = embassy_rp::init(Default::default());

    // USB
    let driver = Driver::new(p.USB, Irqs);
    let mut usb_config = embassy_usb::Config::new(identity::USB_VID, identity::USB_PID);
    usb_config.manufacturer = Some(identity::USB_MANUFACTURER);
    usb_config.product = Some(identity::USB_PRODUCT);
    usb_config.max_power = 100;
    usb_config.max_packet_size_0 = 64;

    // Descriptor buffers and HID state live for the whole program.
    let config_descriptor = static_mut!([u8; 256], [0; 256]);
    let bos_descriptor = static_mut!([u8; 64], [0; 64]);
    let control_buf = static_mut!([u8; 64], [0; 64]);
    let hid_state = static_mut!(State<'static>, State::new());

    let mut builder = Builder::new(
        driver,
        usb_config,
        config_descriptor,
        bos_descriptor,
        &mut [],
        control_buf,
    );
    let hid_config = HidConfig {
        report_descriptor: REPORT_DESCRIPTOR,
        request_handler: None,
        poll_ms: 5,
        max_packet_size: PACKET_SIZE as u16,
        hid_subclass: HidSubclass::No,
        hid_boot_protocol: HidBootProtocol::None,
    };
    let hid = HidReaderWriter::<_, PACKET_SIZE, PACKET_SIZE>::new(&mut builder, hid_state, hid_config);
    let (reader, writer) = hid.split();
    let mut usb = builder.build();

    // Authenticator
    let flash = Flash::<_, Async, FLASH_SIZE>::new(p.FLASH, p.DMA_CH0, Irqs);
    let mut trng = Trng::new(p.TRNG, Irqs, embassy_rp::trng::Config::default());

    let ctap = async {
        // Seed the DRBG with the interrupt-driven TRNG API. The blocking API
        // would stall (or panic on a failed entropy check) before the USB
        // stack gets to run, and the host would fail to enumerate the device.
        let mut seed = [0u8; 32];
        trng.fill_bytes(&mut seed).await;
        let mut hw = Hardware {
            reader,
            writer,
            rng: ChaCha20Rng::from_seed(seed),
            storage: MapStorage::new(
                flash,
                MapConfig::new(STORAGE_RANGE),
                Cache::new(ArrayPageStates::new(), ArrayPagePointers::new(), ArrayKeyPointers::new()),
            ),
            bootsel: p.BOOTSEL,
            cid: 0,
        };
        seed.fill(0);

        let mut authenticator = Authenticator::new(identity::ATTESTATION, &mut hw).await;
        let mut assembler = Assembler::new();
        loop {
            let mut pkt = [0u8; PACKET_SIZE];
            match hw.reader.read(&mut pkt).await {
                Ok(_) => {}
                Err(_) => continue,
            }
            match assembler.feed(&pkt, hw.now_ms()) {
                Rx::Pending => {}
                Rx::Error { cid, code } => hw.send(cid, ctaphid::CMD_ERROR, &[code]).await,
                Rx::Message { cid, cmd, data } => {
                    hw.cid = cid;
                    if let Some((cmd, resp)) = authenticator.handle_hid(cid, cmd, &data, &mut hw).await {
                        hw.send(cid, cmd, &resp).await;
                    }
                }
            }
        }
    };

    join(usb.run(), ctap).await;
}

/// Allocates a `'static` value initialised at runtime.
macro_rules! static_mut {
    ($t:ty, $v:expr) => {{
        static CELL: static_cell::StaticCell<$t> = static_cell::StaticCell::new();
        CELL.init($v)
    }};
}
use static_mut;

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // Never keep running in an undefined state: reboot.
    cortex_m::peripheral::SCB::sys_reset()
}
