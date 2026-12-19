// Derived from upstream source under the Apache License 2.0; see THIRD_PARTY_NOTICES in the public
// export for the project, release and upstream files. Changed by OneSay (Apache-2.0 section 4(b)):
// rewritten for OneSay Desktop; the upstream behaviour it follows is kept.
// Pure ESM Tauri v2 IPC and event-listener bridge helpers for OneSay Desktop UI.
// Zero DOM rendering, zero commercial UI references, and zero hardcoded regions or hosts.

import {
  APP_BUNDLE_ID,
  COMPUTER_USE_EVENT_NAMES,
  DEFAULT_CLOSE_WINDOW_ACTION,
  DESKTOP_IPC_COMMANDS,
  DEVICE_PAIRING_EVENT_NAMES,
  LOCAL_BRIDGE_CHANNELS,
  PRODUCT_NAME,
  SUPPORTED_LOCALES,
  TRAY_EVENT_NAMES,
  UPDATER_EVENT_NAMES,
  resolveCatalogStartupRegion,
} from "./contracts.mjs";

// Updater states during which no new check or install may start (mirrors Rust `app_updater`).
export const UPDATER_BUSY_STATES = Object.freeze([
  "checking",
  "downloading",
  "installing",
  "restart_required",
]);

export const LOCALE_STORAGE_KEY = "onesay.desktop.locale";

export const LOCALE_LABELS = Object.freeze({
  en: "EN",
  "zh-CN": "\u4e2d\u6587",
  ja: "\u65e5\u672c\u8a9e",
});

export function translateDesktopMessage(i18nCatalogs, locale, key, params = {}) {
  const dict = i18nCatalogs?.[locale] ?? i18nCatalogs?.en ?? {};
  let template = dict[key] ?? i18nCatalogs?.en?.[key] ?? key;
  for (const [name, value] of Object.entries(params)) {
    template = template.replaceAll(`{${name}}`, String(value));
  }
  return template;
}

export function detectInitialLocale(win = typeof window !== "undefined" ? window : null) {
  try {
    const saved = win?.localStorage?.getItem(LOCALE_STORAGE_KEY);
    if (saved && SUPPORTED_LOCALES.includes(saved)) return saved;
  } catch {
    // Ignore storage access errors in restricted webviews.
  }
  const nav = win?.navigator ?? (typeof navigator !== "undefined" ? navigator : null);
  const langs = [
    ...(Array.isArray(nav?.languages) ? nav.languages : []),
    nav?.language || "",
  ];
  for (const raw of langs) {
    const norm = String(raw).trim().toLowerCase();
    if (norm.startsWith("zh")) return "zh-CN";
    if (norm.startsWith("ja")) return "ja";
    if (norm.startsWith("en")) return "en";
  }
  return "en";
}

export function getTauriInvoke(win = typeof window !== "undefined" ? window : null) {
  if (!win) return null;
  if (typeof win.__TAURI_INTERNALS__?.invoke === "function") {
    return (cmd, args = {}) => win.__TAURI_INTERNALS__.invoke(cmd, args);
  }
  if (typeof win.__TAURI__?.core?.invoke === "function") {
    return (cmd, args = {}) => win.__TAURI__.core.invoke(cmd, args);
  }
  return null;
}

export function detectHostPlatform(status, nav = typeof navigator !== "undefined" ? navigator : null) {
  const backend = String(status?.platform_backend ?? "");
  if (backend.includes("mac_os")) return "mac_os";
  if (backend.includes("windows")) return "windows";
  if (backend.includes("linux")) return "linux";
  const ua = String(nav?.userAgent ?? "").toLowerCase();
  if (ua.includes("mac os") || ua.includes("macintosh")) return "mac_os";
  if (ua.includes("windows")) return "windows";
  return "linux";
}

export async function fetchJsonAsset(path) {
  const res = await fetch(path, { cache: "no-store" });
  if (!res.ok) {
    throw new Error(`Failed to load ${path}: HTTP ${res.status}`);
  }
  return res.json();
}

export function buildPreviewFallbackState(regionsCatalog) {
  const entries = Object.values(regionsCatalog?.regions ?? {}).sort((a, b) =>
    String(a.region_id).localeCompare(String(b.region_id)),
  );
  const regions = entries.map((profile) => ({
    region_id: profile.region_id,
    display_name: profile.display_name,
    workspace_url: profile.workspace_url,
    livekit_ws_url: profile.livekit_ws_url,
    updater_manifest_url: profile.updater_manifest_url,
  }));
  // Same startup rule as the Rust shell: explicit default_region, else auto_region_order.
  const startup = resolveCatalogStartupRegion(regionsCatalog);
  const active = startup.ok ? regionsCatalog.regions[startup.regionId] : entries[0];

  const allowedSuffixes = [
    ...(Array.isArray(regionsCatalog?.allowed_domain_suffixes)
      ? regionsCatalog.allowed_domain_suffixes
      : []),
    ...(Array.isArray(regionsCatalog?.additional_icp_domain_suffixes)
      ? regionsCatalog.additional_icp_domain_suffixes
      : []),
  ];

  const status = {
    product_name: PRODUCT_NAME,
    bundle_id: APP_BUNDLE_ID,
    server_now_epoch_ms: 0,
    active_region_id: active?.region_id ?? "",
    workspace_url: active?.workspace_url ?? "",
    livekit_ws_url: active?.livekit_ws_url ?? "",
    allowed_domain_suffixes: allowedSuffixes,
    platform_backend: "windows_win_rt_d3d11",
    sandbox_profile: "windows_app_container",
    pending_approvals_count: 0,
    offline_engine_state: { state: "not_installed" },
    local_bridge_channels: LOCAL_BRIDGE_CHANNELS.map((channel) => ({
      channel,
      state: "disabled",
      transport_mode: "local_home_ip",
      disclaimer_accepted: false,
      disclaimer_version: null,
      accepted_at_epoch_ms: null,
      accepted_by_principal_id: null,
    })),
    close_action: DEFAULT_CLOSE_WINDOW_ACTION,
  };
  // The browser preview has no native updater: report it as off instead of claiming updates run.
  const updateStatus = {
    current_version: "",
    state: "disabled",
    reason: "preview_mode",
    last_checked_at_epoch_ms: null,
    automatic_check_interval_secs: 0,
  };
  const devicePairing = {
    phase: "unpaired",
    region_id: active?.region_id ?? "",
    keyring_supported: true,
    device_id: null,
    environment_id: null,
    project_id: null,
    channel_state: "stopped",
    user_code: null,
    verification_uri: null,
    verification_uri_complete: null,
    expires_in_secs: null,
    poll_interval_secs: null,
    error_code: null,
  };
  return { status, regions, approvals: [], updateStatus, devicePairing };
}

export function describeUpdateState(update, t) {
  const state = update?.state ?? "idle";
  switch (state) {
    case "available":
      return t("updater.state.available", { version: update.offer?.version ?? "" });
    case "downloading": {
      const total = Number(update.total_bytes);
      const done = Number(update.downloaded_bytes);
      const progress =
        Number.isFinite(total) && total > 0 && Number.isFinite(done)
          ? ` (${Math.min(100, Math.floor((done / total) * 100))}%)`
          : "";
      return `${t("updater.state.downloading", { version: update.version ?? "" })}${progress}`;
    }
    case "installing":
      return t("updater.state.installing", { version: update.version ?? "" });
    case "restart_required":
      return t("updater.state.restart_required", { version: update.version ?? "" });
    case "failed":
      return t(update.stage === "install" ? "updater.failed.install" : "updater.failed.check");
    case "disabled":
    case "checking":
    case "up_to_date":
    case "idle":
      return t(`updater.state.${state}`);
    default:
      return t("updater.state.idle");
  }
}

export function attachTrayEventListeners(
  win,
  {
    onCheckStatus,
    onOpenSettings,
    onCloseRequested,
    onCloseDismissed,
    onUpdaterState,
    onUpdaterAvailable,
    onComputerUseCardOpened,
    onComputerUseCardClosed,
    onDevicePairingState,
  } = {},
) {
  const cleanups = [];
  if (!win) {
    return () => {};
  }

  const register = (eventName, handler) => {
    if (typeof handler !== "function") return;
    if (typeof win.__TAURI__?.event?.listen === "function") {
      let active = true;
      let unlistenFn = null;
      Promise.resolve(win.__TAURI__.event.listen(eventName, (evt) => handler(evt)))
        .then((fn) => {
          if (typeof fn === "function") {
            if (!active) {
              fn();
            } else {
              unlistenFn = fn;
            }
          }
        })
        .catch(() => {
          // Ignore tray listener errors outside native shell.
        });
      cleanups.push(() => {
        active = false;
        if (typeof unlistenFn === "function") {
          try {
            unlistenFn();
          } catch {
            // Ignore cleanup errors during window unload.
          }
        }
      });
      return;
    }

    const internals = win.__TAURI_INTERNALS__;
    if (
      typeof internals?.invoke === "function" &&
      typeof internals?.transformCallback === "function"
    ) {
      let active = true;
      let eventId = null;
      const callbackId = internals.transformCallback((evt) => handler(evt));
      Promise.resolve(
        internals.invoke("plugin:event|listen", {
          event: eventName,
          target: { kind: "Any" },
          handler: callbackId,
        }),
      )
        .then((id) => {
          eventId = id;
          if (!active && eventId !== null && eventId !== undefined) {
            win.__TAURI_EVENT_PLUGIN_INTERNALS__?.unregisterListener?.(eventName, eventId);
            void Promise.resolve(
              internals.invoke("plugin:event|unlisten", { event: eventName, eventId }),
            ).catch(() => {});
            internals.unregisterCallback?.(callbackId);
          }
        })
        .catch(() => {
          internals.unregisterCallback?.(callbackId);
        });

      cleanups.push(() => {
        active = false;
        if (eventId !== null && eventId !== undefined) {
          win.__TAURI_EVENT_PLUGIN_INTERNALS__?.unregisterListener?.(eventName, eventId);
          void Promise.resolve(
            internals.invoke("plugin:event|unlisten", { event: eventName, eventId }),
          ).catch(() => {});
        }
        internals.unregisterCallback?.(callbackId);
      });
    }
  };

  register(TRAY_EVENT_NAMES.CHECK_STATUS, onCheckStatus);
  register(TRAY_EVENT_NAMES.OPEN_SETTINGS, onOpenSettings);
  register(TRAY_EVENT_NAMES.CLOSE_REQUESTED, onCloseRequested);
  register(TRAY_EVENT_NAMES.CLOSE_DISMISSED, onCloseDismissed);
  register(UPDATER_EVENT_NAMES.STATE, onUpdaterState);
  register(UPDATER_EVENT_NAMES.AVAILABLE, onUpdaterAvailable);
  register(COMPUTER_USE_EVENT_NAMES.CARD_OPENED, onComputerUseCardOpened);
  register(COMPUTER_USE_EVENT_NAMES.CARD_CLOSED, onComputerUseCardClosed);
  register(DEVICE_PAIRING_EVENT_NAMES.STATE, onDevicePairingState);

  return () => {
    for (const fn of cleanups.splice(0)) {
      fn();
    }
  };
}

export function syncInitialDesktopLocale(invoke, locale) {
  if (typeof invoke !== "function" || !SUPPORTED_LOCALES.includes(locale)) {
    return Promise.resolve(false);
  }
  return Promise.resolve(invoke(DESKTOP_IPC_COMMANDS.SET_DESKTOP_LOCALE, { locale }))
    .then(() => true)
    .catch(() => false);
}
