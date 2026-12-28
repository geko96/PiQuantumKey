# PiQuantumKey

Autenticador FIDO2 en Rust para **Raspberry Pi Pico 2 / Pico 2 W
(RP2350)**, con credenciales post-cuánticas **ML-DSA (FIPS 204)**.

| Carpeta      | Contenido |
|--------------|-----------|
| `fido-core/` | Núcleo `no_std` independiente del hardware: CTAPHID, CTAP 2.1, criptografía, certificado de attestation. |
| `firmware/`  | Firmware Embassy para el RP2350: USB HID, flash, TRNG, botón BOOTSEL. |
| `fido-sim/`  | Simulador en PC: el mismo núcleo hablando CTAPHID por stdin/stdout. |
| `Agent/`     | `pqkey-agent`: ssh-agent para la clave SSH post-cuántica guardada en la placa (Linux). |
| `tools/`     | `elf2uf2.py` (genera el `.uf2`), `interop_test.py` (prueba con python-fido2 y OpenSSL) y `ssh_interop_test.sh` (prueba con OpenSSH). |

## Algoritmos

| Algoritmo | COSE | Clave pública | Firma |
|-----------|------|---------------|-------|
| ML-DSA-65 | -49  | 1952 bytes    | 3309 bytes |
| ML-DSA-44 | -48  | 1312 bytes    | 2420 bytes |
| ML-DSA-87 | -50  | 2592 bytes    | 4627 bytes |
| ES256     | -7   | 65 bytes      | ~71 bytes |

Las claves ML-DSA se publican como COSE `AKP` (RFC 9964). La implementación es
[`libcrux-ml-dsa`](https://crates.io/crates/libcrux-ml-dsa) (portable,
verificada formalmente); ECDSA/ECDH P-256 vienen de RustCrypto.

## Descarga

El firmware precompilado está disponible en [GitHub Releases](https://github.com/geko96/PiQuantumKey/releases/latest):

- [`piquantumkey.uf2`](https://github.com/geko96/PiQuantumKey/releases/latest/download/piquantumkey.uf2)

Para flashear: mantener BOOTSEL apretado al conectar la placa y copiar
`piquantumkey.uf2` a la unidad `RP2350` (o `picotool load -x` con el ELF).

## Compilar y probar

```sh
# Tests del núcleo (en la PC)
cargo test

# Prueba de interoperabilidad (necesita python-fido2 y OpenSSL >= 3.5)
cargo build -p fido-sim
python3 tools/interop_test.py target/debug/fido-sim

# Firmware
rustup target add thumbv8m.main-none-eabihf
cd firmware
cargo build --release
python3 ../tools/elf2uf2.py \
    target/thumbv8m.main-none-eabihf/release/piquantumkey target/piquantumkey.uf2
```

## Uso

- **Presencia de usuario:** botón BOOTSEL. Hay 30 segundos para apretarlo.
- **Reset:** solo dentro de los 10 segundos posteriores a conectar la placa.
- **Identidad del dispositivo:** `firmware/src/identity.rs` (datos del
  certificado de attestation, AAGUID, VID/PID y nombres USB). El certificado
  se genera en la placa en el primer arranque y sobrevive a un reset FIDO.

## Clave SSH post-cuántica

La placa puede guardar una clave SSH `ssh-mldsa44-ed25519` (firma compuesta
ML-DSA-44 + Ed25519, OpenSSH 10.6 o posterior). OpenSSH no tiene un tipo de
clave FIDO post-cuántico, así que no pasa por FIDO: `pqkey-agent` es un
ssh-agent que reenvía cada pedido de firma a la placa por un comando propio de
CTAPHID (`fido-core/src/ssh.rs`). La clave privada se genera en la placa y no
sale de ella; cada firma pide apretar BOOTSEL.

```sh
cargo build --release -p pqkey-agent      # binario: target/release/pqkey-agent

pqkey-agent -C "yo@ejemplo.com" generate  # crea la clave e imprime la pública
pqkey-agent public                        # vuelve a imprimirla (authorized_keys)
pqkey-agent agent                         # agente en $XDG_RUNTIME_DIR/pqkey-agent.sock
pqkey-agent delete                        # borra la clave
```

En `~/.ssh/config` del cliente:

```
Host mi-servidor
    IdentityAgent ${XDG_RUNTIME_DIR}/pqkey-agent.sock
    PubkeyAcceptedAlgorithms +ssh-mldsa44-ed25519
```

El servidor también necesita OpenSSH 10.6+ y aceptar el tipo
(`PubkeyAcceptedAlgorithms +ssh-mldsa44-ed25519` en `sshd_config`). OpenSSH 10.4
usa el nombre `ssh-mldsa44-ed25519@openssh.com`: pasar `--key-type` con ese
nombre.

- La clave SSH es independiente de FIDO: un reset FIDO no la borra, y
  `generate` no reemplaza una clave existente (hay que borrarla antes).
- La placa firma mensajes de hasta 7608 bytes.
- Prueba sin hardware, contra las herramientas de OpenSSH y un `sshd` local:
  `tools/ssh_interop_test.sh target/debug/fido-sim target/debug/pqkey-agent`.

## Estado

Implementado: getInfo, makeCredential, getAssertion, getNextAssertion,
clientPIN (protocolos 1 y 2, tokens con permisos), reset, selection,
credentialManagement (listar y borrar), credenciales residentes (64),
attestation `packed` con certificado propio, clave SSH
`ssh-mldsa44-ed25519` con agente para la PC.

No implementado: U2F/CTAP1, extensiones (`hmac-secret`, `credProtect`,
`credBlob`, `largeBlob`, `minPinLength`), authenticatorConfig, attestation
empresarial, aplicaciones OATH/OTP/CCID, LED y soporte para RP2040/ESP32.

Seguridad:

- El almacenamiento en flash no está cifrado ni ligado a OTP/secure boot: quien
  lea la flash obtiene el secreto maestro y el hash del PIN.
- La clave SSH no pide PIN: quien tenga la placa conectada y pueda apretar el
  botón puede firmar con ella.
- La attestation usa ECDSA P-256: un certificado ML-DSA más la firma y la clave
  ML-DSA de la credencial no entran en el máximo de 7609 bytes de CTAPHID.
- La pila crece hacia el heap sin protección; el peor caso medido (firma
  ML-DSA-87) usa ~180 KiB de los ~418 KiB disponibles.
