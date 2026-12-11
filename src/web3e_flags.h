#pragma once

// Sketch-side build switches (included from main.cpp).
// Also force-included into every library .c/.cpp file (Web3E, ESP32-SetupPortal)
// via platformio.ini build_flags = -include src/web3e_flags.h
//
// Uncomment to strip Web3E logging (WEB3E_PRINT / WEB3E_PRINTLN become no-ops;
// strings and log-only expressions are discarded at preprocess time):
#define WEB3E_RELEASE

// ===== DIAGNOSTICS =====
// GARAGE_ENABLE_DIAGNOSTICS (default 1; set -DGARAGE_ENABLE_DIAGNOSTICS=0 in
// platformio.ini, see env:esp32dev_nodiag)
//   1 = Web3E WiFiConnection records Wi-Fi connect diagnostics (NVS "wifidiag"),
//       TcpBridge sends them once per boot to SmartLayerProxy (opcode 0x0A),
//       and the setup portal shows the "send diagnostics" option checkbox
//       (option 0, bit 0 of the portal options byte at EEPROM 1349;
//       unticking it stops the 0x0A send).
//   0 = no diagnostics: no 0x0A frame, no consent checkbox, and (with a Web3E
//       that supports WEB3E_ENABLE_DIAGNOSTICS) no collection either.
//       OTA, door control and revoke are unaffected.
#ifndef GARAGE_ENABLE_DIAGNOSTICS
#define GARAGE_ENABLE_DIAGNOSTICS 1
#endif

#if !GARAGE_ENABLE_DIAGNOSTICS
// Web3E (feature/diagnostics-flag and later): compile out WiFiDiagnostics
// collection + TcpBridge 0x0A send. Harmless no-op on Web3E v1.48.
#ifndef WEB3E_ENABLE_DIAGNOSTICS
#define WEB3E_ENABLE_DIAGNOSTICS 0
#endif
#endif

#if !GARAGE_ENABLE_DIAGNOSTICS && defined(WEB3E_ENABLE_DIAGNOSTICS) && WEB3E_ENABLE_DIAGNOSTICS
#error "GARAGE_ENABLE_DIAGNOSTICS=0 requires WEB3E_ENABLE_DIAGNOSTICS=0"
#endif
