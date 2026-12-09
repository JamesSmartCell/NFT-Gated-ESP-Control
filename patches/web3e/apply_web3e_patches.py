"""
Apply GarageDoor resilience patches to the Web3E libdep in-place.

Idempotent: each hunk is guarded by a GARAGEDOOR_PATCH marker.
Runs as a PlatformIO pre-script after ensuring the Web3E package is installed.
"""

Import("env")  # noqa: F821 — provided by PlatformIO

import os
import subprocess
from pathlib import Path


MARK = "GARAGEDOOR_PATCH"


def _ensure_web3e_installed():
    libdeps = Path(env["PROJECT_LIBDEPS_DIR"]) / env["PIOENV"] / "Web3E"
    if libdeps.exists():
        return libdeps

    print("[patch_web3e] Web3E not present — installing lib deps first")
    # Use the same PlatformIO that is running this script
    pio = env.subst("$PYTHONEXE")
    subprocess.check_call(
        [pio, "-m", "platformio", "pkg", "install", "-e", env["PIOENV"]],
        cwd=env["PROJECT_DIR"],
    )
    if not libdeps.exists():
        # Fallback name variants
        parent = Path(env["PROJECT_LIBDEPS_DIR"]) / env["PIOENV"]
        for child in parent.iterdir() if parent.exists() else []:
            if "Web3E" in child.name or "web3e" in child.name.lower():
                return child
        raise SystemExit("[patch_web3e] ERROR: Web3E libdep still missing after install")
    return libdeps


def _replace_once(path: Path, old: str, new: str, label: str) -> None:
    text = path.read_text(encoding="utf-8")
    if label in text or (MARK in new and new.strip() and new in text):
        print(f"[patch_web3e] skip {path.name}: {label} (already applied)")
        return
    if old not in text:
        # Heuristic: if a distinctive line from `new` is already present, treat as applied
        probe_lines = [ln.strip() for ln in new.splitlines() if ln.strip() and "GARAGEDOOR" not in ln]
        if probe_lines and all(p in text for p in probe_lines[:2]):
            print(f"[patch_web3e] skip {path.name}: {label} (content already present)")
            return
        raise SystemExit(
            f"[patch_web3e] ERROR: pattern not found in {path} for {label}"
        )
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    print(f"[patch_web3e] applied {path.name}: {label}")


def patch_captive_portal(root: Path) -> None:
    path = root / "src" / "portal" / "CaptivePortal.cpp"
    old = """    if (timeoutMs > 0)
    {
      unsigned long elapsed = millis() - startMs;
      if (elapsed >= timeoutMs)
      {
        timedOut = true;
        WEB3E_PRINTLN("[Portal] Timeout reached - exiting portal");
      }
    }"""
    new = """    // GARAGEDOOR_PATCH portal-idle-timeout: do not time out while a station is
    // associated with the softAP (user mid-provisioning). Only idle time counts.
    if (timeoutMs > 0)
    {
      if (apHasConnectedClients())
      {
        startMs = millis();
      }
      else
      {
        unsigned long elapsed = millis() - startMs;
        if (elapsed >= timeoutMs)
        {
          timedOut = true;
          WEB3E_PRINTLN("[Portal] Idle timeout reached - exiting portal");
        }
      }
    }"""
    _replace_once(path, old, new, "portal-idle-timeout")


def patch_tcp_bridge_h(root: Path) -> None:
    path = root / "src" / "TcpBridge.h"
    old = """#define CONNECTION_TIMEOUT_MS 60000L
#define SESSION_TIMEOUT_MS (15 * 60 * 1000L)
#define KEEP_ALIVE_INTERVAL_MS (5 * 60 * 1000L)
// From armStartupWatchdog() until the session is confirmed. Fires even if
// setup() is blocked inside WiFi or WiFiClient::connect().
#define STARTUP_WATCHDOG_MS 30000L
#define TCP_PACKET_BUFFER_SIZE 512"""
    new = """// GARAGEDOOR_PATCH bridge-resilience: overridable timeouts; long give-up window
#ifndef CONNECTION_TIMEOUT_MS
#define CONNECTION_TIMEOUT_MS 60000L
#endif
#define SESSION_TIMEOUT_MS (15 * 60 * 1000L)
#define KEEP_ALIVE_INTERVAL_MS (5 * 60 * 1000L)
// From armStartupWatchdog() until the session is confirmed. Fires even if
// setup() is blocked inside WiFi or WiFiClient::connect().
#ifndef STARTUP_WATCHDOG_MS
#define STARTUP_WATCHDOG_MS 30000L
#endif
// After this much continuous bridge-down time with WiFi up, allow a last-resort reboot.
#ifndef BRIDGE_GIVE_UP_MS
#define BRIDGE_GIVE_UP_MS (30UL * 60UL * 1000UL)
#endif
#ifndef BRIDGE_RETRY_MIN_MS
#define BRIDGE_RETRY_MIN_MS 5000UL
#endif
#ifndef BRIDGE_RETRY_MAX_MS
#define BRIDGE_RETRY_MAX_MS (5UL * 60UL * 1000UL)
#endif
#define TCP_PACKET_BUFFER_SIZE 512"""
    _replace_once(path, old, new, "bridge-resilience")

    old2 = """    /** One-shot. Call at the start of setup(), before WiFi. */
    static void armStartupWatchdog();
    void startConnection();"""
    new2 = """    /** One-shot. Call at the start of setup(), before WiFi. */
    static void armStartupWatchdog();
    /** Disarm startup watchdog once Wi-Fi is up / app handles bridge retries. */
    static void disarmStartupWatchdog(); // GARAGEDOOR_PATCH public-disarm
    void startConnection();"""
    _replace_once(path, old2, new2, "public-disarm")

    old3 = """    void checkConnection();
    void connectionCheck();
    static void disarmStartupWatchdog();

    Web3 *web3;"""
    new3 = """    void checkConnection();
    void connectionCheck();
    // GARAGEDOOR_PATCH public-disarm-private-remove (declaration moved to public)

    Web3 *web3;"""
    _replace_once(path, old3, new3, "public-disarm-private-remove")

    # Add backoff state members
    old4 = """    long unconnectedTimer = 0;
    long sessionStart = 0;
    uint16_t port;
};"""
    new4 = """    long unconnectedTimer = 0;
    long sessionStart = 0;
    // GARAGEDOOR_PATCH bridge-backoff state
    long bridgeDownSince = 0;
    long nextBridgeRetryMs = 0;
    uint32_t bridgeRetryDelayMs = BRIDGE_RETRY_MIN_MS;
    uint16_t port;
};"""
    _replace_once(path, old4, new4, "bridge-backoff")


def patch_tcp_bridge_cpp(root: Path) -> None:
    path = root / "src" / "TcpBridge.cpp"

    old_wd = """static void onStartupWatchdog(void *)
{
    WEB3E_PRINTLN("Startup watchdog: not confirmed after 30s, restarting");
    ESP.restart();
}"""
    new_wd = """// GARAGEDOOR_PATCH startup-watchdog-wifi-aware
static void onStartupWatchdog(void *)
{
    // If STA already has an IP, the hang is bridge/server-side — do not reboot-loop.
    if (WiFi.status() == WL_CONNECTED)
    {
        WEB3E_PRINTLN("Startup watchdog: WiFi up but bridge not confirmed — keeping WiFi, no restart");
        return;
    }
    WEB3E_PRINTLN("Startup watchdog: not confirmed after 30s, restarting");
    ESP.restart();
}"""
    _replace_once(path, old_wd, new_wd, "startup-watchdog-wifi-aware")

    old_reset = """void TcpBridge::checkReset()
{
    if (connectionValidCountdown <= 0)
    {
        ESP.restart();
    }
    connectionValidCountdown--;
}"""
    new_reset = """// GARAGEDOOR_PATCH checkReset-no-reboot-when-wifi-up
void TcpBridge::checkReset()
{
    if (connectionValidCountdown <= 0)
    {
        if (WiFi.status() == WL_CONNECTED)
        {
            // Bridge still down after N attempts — keep trying; connectionCheck owns give-up.
            WEB3E_PRINTLN("Bridge connect attempts exhausted — refreshing countdown (WiFi up)");
            connectionValidCountdown = 20;
            return;
        }
        ESP.restart();
    }
    connectionValidCountdown--;
}"""
    _replace_once(path, old_reset, new_reset, "checkReset-no-reboot-when-wifi-up")

    old_cc = """void TcpBridge::connectionCheck()
{
    switch (connectionState)
    {
    case ConnectionStage::unconnected:
    case ConnectionStage::handshake:
    case ConnectionStage::have_token:
        if (unconnectedTimer == 0)
        {
            unconnectedTimer = millis();
        }
        else
        {
            if (millis() - unconnectedTimer > CONNECTION_TIMEOUT_MS)
            {
                WEB3E_PRINTLN("Unconnected for too long, restarting");
                ESP.restart();
            }
        }
        break;
    case ConnectionStage::confirmed:
        unconnectedTimer = 0;
        break;
    }
}"""
    new_cc = """// GARAGEDOOR_PATCH connectionCheck-backoff
void TcpBridge::connectionCheck()
{
    switch (connectionState)
    {
    case ConnectionStage::unconnected:
    case ConnectionStage::handshake:
    case ConnectionStage::have_token:
        if (unconnectedTimer == 0)
        {
            unconnectedTimer = millis();
            if (bridgeDownSince == 0)
                bridgeDownSince = millis();
        }
        else if (millis() - unconnectedTimer > CONNECTION_TIMEOUT_MS)
        {
            if (WiFi.status() == WL_CONNECTED)
            {
                WEB3E_PRINTLN("Bridge unreachable — soft-reset connection, keeping WiFi");
                unconnectedTimer = millis();
                resetConnection();
                if (bridgeDownSince > 0 &&
                    (millis() - bridgeDownSince) > (long)BRIDGE_GIVE_UP_MS)
                {
                    WEB3E_PRINTLN("Bridge unreachable for 30+ min — last-resort restart");
                    ESP.restart();
                }
            }
            else
            {
                WEB3E_PRINTLN("Unconnected for too long, restarting");
                ESP.restart();
            }
        }
        break;
    case ConnectionStage::confirmed:
        unconnectedTimer = 0;
        bridgeDownSince = 0;
        bridgeRetryDelayMs = BRIDGE_RETRY_MIN_MS;
        nextBridgeRetryMs = 0;
        break;
    }
}"""
    _replace_once(path, old_cc, new_cc, "connectionCheck-backoff")

    old_maint = """        switch (connectionState)
        {
        case unconnected:
            startConnection();
            break;
        case handshake:
            sendRefreshRequest();
            break;"""
    new_maint = """        switch (connectionState)
        {
        case unconnected:
            // GARAGEDOOR_PATCH maintain-backoff: 5s doubling to ~5 min between connect attempts
            if (nextBridgeRetryMs == 0 || currentMillis >= nextBridgeRetryMs)
            {
                startConnection();
                nextBridgeRetryMs = currentMillis + (long)bridgeRetryDelayMs;
                uint32_t nextDelay = bridgeRetryDelayMs * 2;
                if (nextDelay > BRIDGE_RETRY_MAX_MS || nextDelay < bridgeRetryDelayMs)
                    nextDelay = BRIDGE_RETRY_MAX_MS;
                bridgeRetryDelayMs = nextDelay;
            }
            break;
        case handshake:
            sendRefreshRequest();
            break;"""
    _replace_once(path, old_maint, new_maint, "maintain-backoff")

    # On confirmed login, reset backoff (already in connectionCheck confirmed case);
    # also reset when challenge succeeds — disarm already there.
    old_confirm = """            connectionState = confirmed;
            sessionStart = millis();
            connectionValidCountdown = 20;
            disarmStartupWatchdog();
            WEB3E_PRINTLN("Connected to Script service");"""
    new_confirm = """            connectionState = confirmed;
            sessionStart = millis();
            connectionValidCountdown = 20;
            disarmStartupWatchdog();
            // GARAGEDOOR_PATCH reset-backoff-on-login
            bridgeDownSince = 0;
            bridgeRetryDelayMs = BRIDGE_RETRY_MIN_MS;
            nextBridgeRetryMs = 0;
            WEB3E_PRINTLN("Connected to Script service");"""
    _replace_once(path, old_confirm, new_confirm, "reset-backoff-on-login")


def patch_web3_rpc_refresh_backoff(root: Path) -> None:
    """Back off failed RPC-pair refreshes (universal-node down).

    Stock Web3E retries the refresh on EVERY call while the cached pair is
    older than 7 days: once from loop() each iteration and again at the start
    of each eth_call. With uninode.percolate.one returning 502 each attempt
    costs ~1.2 s, so loop() stalled 1.2 s per iteration (every API request
    waited for it) and every NFT balance query paid it again.
    """
    path = root / "src" / "Web3.cpp"
    old = "bool Web3::maintainCachedRpcPair() {\n"
    new = """// GARAGEDOOR_PATCH rpc-refresh-backoff: after a failed refresh, wait 1 min,
// doubling to 15 min, before asking universal-node again (reset on success).
static bool s_rpcRefreshHaveRetry = false;
static uint32_t s_rpcRefreshRetryAtMs = 0;
static uint32_t s_rpcRefreshBackoffMs = 60UL * 1000UL;

bool Web3::maintainCachedRpcPair() {
"""
    _replace_once(path, old, new, "rpc-refresh-backoff-statics")

    old = """    bool needs = cacheNeedsRefresh(nowUnix);
    if (!dueCheck && !needs) {
        return cachedRpcCount > 0;
    }
"""
    new = """    bool needs = cacheNeedsRefresh(nowUnix);
    if (!dueCheck && !needs) {
        return cachedRpcCount > 0;
    }
    // GARAGEDOOR_PATCH rpc-refresh-backoff-gate
    if (s_rpcRefreshHaveRetry && static_cast<int32_t>(nowMs - s_rpcRefreshRetryAtMs) < 0) {
        return cachedRpcCount > 0;
    }
"""
    _replace_once(path, old, new, "rpc-refresh-backoff-gate")

    old = """    if (!refreshRpcPairFromUninode(withWorkingFeedback)) {
        // Keep using whatever was cached
"""
    new = """    if (!refreshRpcPairFromUninode(withWorkingFeedback)) {
        // GARAGEDOOR_PATCH rpc-refresh-backoff-fail
        s_rpcRefreshHaveRetry = true;
        s_rpcRefreshRetryAtMs = millis() + s_rpcRefreshBackoffMs;
        s_rpcRefreshBackoffMs = s_rpcRefreshBackoffMs >= 15UL * 60UL * 1000UL
                                    ? 15UL * 60UL * 1000UL
                                    : s_rpcRefreshBackoffMs * 2;
        // Keep using whatever was cached
"""
    _replace_once(path, old, new, "rpc-refresh-backoff-fail")

    old = """        return false;
    }
    return cachedRpcCount > 0;
}

string Web3::Web3ClientVersion() {"""
    new = """        return false;
    }
    // GARAGEDOOR_PATCH rpc-refresh-backoff-ok
    s_rpcRefreshHaveRetry = false;
    s_rpcRefreshBackoffMs = 60UL * 1000UL;
    return cachedRpcCount > 0;
}

string Web3::Web3ClientVersion() {"""
    _replace_once(path, old, new, "rpc-refresh-backoff-ok")


def main():
    root = _ensure_web3e_installed()
    print(f"[patch_web3e] Web3E root: {root}")
    patch_captive_portal(root)
    patch_tcp_bridge_h(root)
    patch_tcp_bridge_cpp(root)
    patch_web3_rpc_refresh_backoff(root)
    print("[patch_web3e] done")


main()
