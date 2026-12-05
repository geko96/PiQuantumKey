//! BOOTSEL button reader for the RP2350.
//!
//! `embassy-rp` only ships this for the RP2040. The button pulls the QSPI
//! flash chip-select line low through a resistor, so reading it means
//! floating that pin for a moment, which makes the flash (and therefore all
//! code executing in place) unreachable. The sampling routine therefore runs
//! from RAM with interrupts disabled, like `get_bootsel_button()` in the
//! pico-sdk examples.

use embassy_rp::peripherals::BOOTSEL;
use embassy_rp::Peri;

/// IO_QSPI GPIO_QSPI_SS_CTRL (RP2350 datasheet, IO_QSPI register block).
const QSPI_SS_CTRL: *mut u32 = 0x4003_001C as *mut u32;
/// SIO GPIO_HI_IN: input values of the QSPI/USB pads.
const SIO_GPIO_HI_IN: *const u32 = 0xD000_0008 as *const u32;
/// QSPI_CSN bit in GPIO_HI_IN.
const QSPI_CSN_BIT: u32 = 1 << 27;
/// OEOVER = DISABLE (bits 15:14 = 0b01), FUNCSEL = 0 (XIP chip select).
const CTRL_OUTPUT_DISABLED: u32 = 0x4000;

/// Returns true while the BOOTSEL button is held down.
pub fn is_pressed(_p: Peri<'_, BOOTSEL>) -> bool {
    // SAFETY: interrupts are disabled and the second core is never started,
    // so nothing can touch the flash while its chip select is floating.
    let hi_in = cortex_m::interrupt::free(|_| unsafe { sample() });
    // The button is active low.
    hi_in & QSPI_CSN_BIT == 0
}

/// Floats the flash chip select, samples the QSPI pad inputs and restores
/// the pin.
///
/// # Safety
/// Must be called with interrupts disabled and the flash idle. Lives in RAM
/// and uses inline assembly so no code in flash is executed meanwhile.
#[inline(never)]
#[unsafe(link_section = ".data.ram_func")]
unsafe fn sample() -> u32 {
    let result: u32;
    core::arch::asm!(
        "ldr {orig}, [{ctrl}]",
        // Stop driving chip select...
        "str {val}, [{ctrl}]",
        // ...wait for the line to settle...
        "2:",
        "subs {val}, #4",
        "bne 2b",
        // ...sample it...
        "ldr {val}, [{sio}]",
        // ...and give the pin back to the XIP interface.
        "str {orig}, [{ctrl}]",
        ctrl = in(reg) QSPI_SS_CTRL,
        sio = in(reg) SIO_GPIO_HI_IN,
        orig = out(reg) _,
        val = inout(reg) CTRL_OUTPUT_DISABLED => result,
        options(nostack),
    );
    result
}
