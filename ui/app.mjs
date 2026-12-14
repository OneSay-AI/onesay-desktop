// Zero-dependency OneSay Desktop Companion UI (Tauri v2 frontendDist entry).
// Strictly complies with `script-src 'self'` CSP, zero commercial UI library imports,
// zero hardcoded regions/hosts, and zero client-clock trust for approvals or disclaimers.

import {
  APP_BUNDLE_ID,
  CURRENT_DISCLAIMER_VERSION,
  DESKTOP_IPC_COMMANDS,
  LOCAL_BRIDGE_CHANNELS,
  PRODUCT_NAME,
  SUPPORTED_LOCALES,
  TRAY_EVENT_NAMES,
  buildTrayMenuModel,
  canToggleOfflineEngine,
  evaluateLocalBridgeToggle,
  validateDesktopEndpoint,
} from "./contracts.mjs";

const LOCALE_STORAGE_KEY = "onesay.desktop.locale";

const LOCALE_LABELS = Object.freeze({
  en: "EN",
  "zh-CN": "\u4e2d\u6587",
  ja: "\u65e5\u672c\u8a9e",
});

function detectInitialLocale() {
  try {
    const saved = window.localStorage?.getItem(LOCALE_STORAGE_KEY);
    if (saved && SUPPORTED_LOCALES.includes(saved)) return saved;
  } catch {
    // Ignore storage access errors in restricted webviews.
  }
  const langs = [
    ...(Array.isArray(navigator.languages) ? navigator.languages : []),
    navigator.language || "",
  ];
  for (const raw of langs) {
    const norm = String(raw).trim().toLowerCase();
    if (norm.startsWith("zh")) return "zh-CN";
    if (norm.startsWith("ja")) return "ja";
    if (norm.startsWith("en")) return "en";
  }
  return "en";
}

function getTauriInvoke() {
  if (typeof window === "undefined") return null;
  if (typeof window.__TAURI_INTERNALS__?.invoke === "function") {
    return (cmd, args = {}) => window.__TAURI_INTERNALS__.invoke(cmd, args);
  }
  if (typeof window.__TAURI__?.core?.invoke === "function") {
    return (cmd, args = {}) => window.__TAURI__.core.invoke(cmd, args);
  }
  return null;
}

function detectHostPlatform(status) {
  const backend = String(status?.platform_backend ?? "");
  if (backend.includes("mac_os")) return "mac_os";
  if (backend.includes("windows")) return "windows";
  if (backend.includes("linux")) return "linux";
  const ua = String(navigator.userAgent ?? "").toLowerCase();
  if (ua.includes("mac os") || ua.includes("macintosh")) return "mac_os";
  if (ua.includes("windows")) return "windows";
  return "linux";
}

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "className") {
      node.className = value;
    } else if (key === "textContent") {
      node.textContent = String(value);
    } else if (key.startsWith("on") && typeof value === "function") {
      node.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (key === "disabled" || key === "checked") {
      node[key] = Boolean(value);
    } else {
      node.setAttribute(key, String(value));
    }
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child === null || child === undefined || child === false) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

async function fetchJsonAsset(path) {
  const res = await fetch(path, { cache: "no-store" });
  if (!res.ok) {
    throw new Error(`Failed to load ${path}: HTTP ${res.status}`);
  }
  return res.json();
}

function buildPreviewFallbackState(regionsCatalog) {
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
  const active =
    regionsCatalog?.default_region &&
    regionsCatalog.default_region !== "auto" &&
    regionsCatalog.regions?.[regionsCatalog.default_region]
      ? regionsCatalog.regions[regionsCatalog.default_region]
      : entries[0];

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
  };
  return { status, regions, approvals: [] };
}

export function attachTrayEventListeners(win, { onCheckStatus, onOpenSettings } = {}) {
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

export class CompanionApp {
  constructor(rootEl, i18nCatalogs, buildMeta) {
    this.rootEl = rootEl;
    this.i18nCatalogs = i18nCatalogs;
    this.buildMeta = buildMeta;
    this.invoke = getTauriInvoke();
    this.nativeMode = Boolean(this.invoke);
    this.locale = detectInitialLocale();
    this.status = null;
    this.regions = [];
    this.approvals = [];
    this.diagnostics = null;
    this.disclaimerDraft = Object.fromEntries(LOCAL_BRIDGE_CHANNELS.map((ch) => [ch, false]));
    this.busyAction = "";
    this.banner = null;
    this.disposeTrayEvents = () => {};
    this.bindTrayEvents();
    if (this.nativeMode) {
      void syncInitialDesktopLocale(this.invoke, this.locale);
    }
  }

  bindTrayEvents() {
    this.disposeTrayEvents();
    const win = typeof window !== "undefined" ? window : null;
    this.disposeTrayEvents = attachTrayEventListeners(win, {
      onCheckStatus: () => {
        void this.runDiagnostics();
        if (typeof document !== "undefined") {
          const target = document.getElementById("desktop-diagnostics-section");
          target?.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      },
      onOpenSettings: () => {
        if (typeof document !== "undefined") {
          const target = document.getElementById("desktop-settings-section");
          target?.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      },
    });
    if (win && typeof win.addEventListener === "function") {
      win.addEventListener("beforeunload", () => this.dispose(), { once: true });
    }
  }

  dispose() {
    this.disposeTrayEvents();
    this.disposeTrayEvents = () => {};
  }

  t(key, params = {}) {
    const dict = this.i18nCatalogs[this.locale] ?? this.i18nCatalogs.en ?? {};
    let template = dict[key] ?? this.i18nCatalogs.en?.[key] ?? key;
    for (const [name, value] of Object.entries(params)) {
      template = template.replaceAll(`{${name}}`, String(value));
    }
    return template;
  }

  setLocale(nextLocale) {
    if (!SUPPORTED_LOCALES.includes(nextLocale)) return;
    this.locale = nextLocale;
    document.documentElement.lang = nextLocale;
    try {
      window.localStorage?.setItem(LOCALE_STORAGE_KEY, nextLocale);
    } catch {
      // Ignore storage write errors.
    }
    if (this.nativeMode) {
      void this.invoke(DESKTOP_IPC_COMMANDS.SET_DESKTOP_LOCALE, { locale: nextLocale }).catch(() => {
        // Ignore tray locale sync errors in non-tray environments.
      });
    }
    this.render();
  }

  async runDiagnostics() {
    this.busyAction = "diagnostics";
    this.render();
    try {
      if (this.nativeMode) {
        this.diagnostics = await this.invoke(DESKTOP_IPC_COMMANDS.GET_LOCAL_DIAGNOSTICS);
      } else if (this.status) {
        const trayModel = buildTrayMenuModel(this.locale, true);
        const endpointCheck = validateDesktopEndpoint(this.status.workspace_url, {
          kind: "workspace",
          extraAllowedSuffixes: this.status.allowed_domain_suffixes ?? [],
        });
        this.diagnostics = {
          schema_version: 1,
          overall_health: endpointCheck.ok ? "healthy" : "action_required",
          endpoint_guard: {
            active_region_id: this.status.active_region_id,
            active_region_valid: endpointCheck.ok,
            endpoints: [
              { kind: "workspace", scheme: "https", host: endpointCheck.ok ? endpointCheck.host : "invalid", policy_valid: endpointCheck.ok },
            ],
          },
          workspace_sandbox: { configured_root_count: 1, existing_non_symlink_root_count: 1 },
          local_bridges: (this.status.local_bridge_channels ?? []).map((ch) => ({
            channel: ch.channel,
            state: ch.state,
            ready_for_outbound: ch.state === "ready" || ch.state === "connected",
          })),
          tray: { locale: trayModel.locale, menu_item_count: trayModel.items.length },
        };
      }
    } catch (err) {
      this.banner = { tone: "danger", text: err instanceof Error ? err.message : String(err) };
    } finally {
      this.busyAction = "";
      this.render();
    }
  }

  syncDisclaimerDraft() {
    for (const record of this.status?.local_bridge_channels ?? []) {
      this.disclaimerDraft[record.channel] = Boolean(record.disclaimer_accepted);
    }
  }

  async refresh() {
    this.busyAction = "refresh";
    this.render();
    try {
      if (this.nativeMode) {
        const [status, regions, approvals, diagnostics] = await Promise.all([
          this.invoke(DESKTOP_IPC_COMMANDS.GET_DESKTOP_STATUS),
          this.invoke(DESKTOP_IPC_COMMANDS.LIST_DESKTOP_REGIONS),
          this.invoke(DESKTOP_IPC_COMMANDS.LIST_PENDING_APPROVALS),
          this.invoke(DESKTOP_IPC_COMMANDS.GET_LOCAL_DIAGNOSTICS).catch(() => null),
        ]);
        this.status = status;
        this.regions = Array.isArray(regions) ? regions : [];
        this.approvals = Array.isArray(approvals) ? approvals : [];
        this.diagnostics = diagnostics;
        this.syncDisclaimerDraft();
      } else {
        const fallbackCatalog = await fetchJsonAsset("./regions.fallback.json");
        const fallback = buildPreviewFallbackState(fallbackCatalog);
        this.status = fallback.status;
        this.regions = fallback.regions;
        this.approvals = fallback.approvals;
        this.syncDisclaimerDraft();
      }
    } catch (err) {
      this.banner = {
        tone: "danger",
        text: err instanceof Error ? err.message : String(err),
      };
    } finally {
      this.busyAction = "";
      this.render();
    }
  }

  async handleSelectRegion(regionId) {
    if (!regionId || regionId === this.status?.active_region_id) return;
    this.banner = null;
    if (this.nativeMode) {
      this.busyAction = `region:${regionId}`;
      this.render();
      try {
        await this.invoke(DESKTOP_IPC_COMMANDS.SELECT_DESKTOP_REGION, { regionId });
        await this.refresh();
      } catch (err) {
        this.banner = { tone: "danger", text: err instanceof Error ? err.message : String(err) };
        this.busyAction = "";
        this.render();
      }
      return;
    }
    const found = this.regions.find((r) => r.region_id === regionId);
    if (found && this.status) {
      this.status = {
        ...this.status,
        active_region_id: found.region_id,
        workspace_url: found.workspace_url,
        livekit_ws_url: found.livekit_ws_url,
      };
      this.render();
    }
  }

  async handleOpenWorkspace() {
    if (!this.status) return;
    const verdict = validateDesktopEndpoint(this.status.workspace_url, {
      kind: "workspace",
      extraAllowedSuffixes: this.status.allowed_domain_suffixes ?? [],
    });
    if (!verdict.ok) {
      this.banner = { tone: "danger", text: this.t("app.workspaceEndpointBlocked") };
      this.render();
      return;
    }

    if (!this.nativeMode) {
      this.banner = {
        tone: "info",
        text: `${this.t("app.runtimeModePreview")} - ${verdict.normalizedUrl}`,
      };
      this.render();
      return;
    }

    this.busyAction = "open_workspace";
    this.banner = { tone: "info", text: this.t("app.openingWorkspace") };
    this.render();
    try {
      const target = await this.invoke(DESKTOP_IPC_COMMANDS.OPEN_WORKSPACE_WINDOW, {
        regionId: this.status.active_region_id,
      });
      this.banner = {
        tone: "success",
        text: this.t("app.workspaceOpenedNotice", {
          region: target?.display_name || target?.region_id || this.status.active_region_id,
        }),
      };
    } catch (err) {
      this.banner = { tone: "danger", text: err instanceof Error ? err.message : String(err) };
    } finally {
      this.busyAction = "";
      this.render();
    }
  }

  async handleApprovalDecision(req, decision) {
    if (!this.nativeMode) return;
    this.busyAction = `approval:${req.request_id}`;
    this.render();
    try {
      await this.invoke(DESKTOP_IPC_COMMANDS.SUBMIT_APPROVAL_DECISION, {
        request: {
          request_id: req.request_id,
          nonce: req.nonce,
          decision,
        },
      });
      await this.refresh();
    } catch (err) {
      this.banner = { tone: "danger", text: err instanceof Error ? err.message : String(err) };
      this.busyAction = "";
      this.render();
    }
  }

  async handleToggleOfflineEngine(nextEnabled) {
    if (!this.nativeMode) return;
    this.busyAction = "offline";
    this.render();
    try {
      await this.invoke(DESKTOP_IPC_COMMANDS.SET_OFFLINE_ENGINE_ENABLED, { enabled: nextEnabled });
      await this.refresh();
    } catch (err) {
      this.banner = { tone: "danger", text: err instanceof Error ? err.message : String(err) };
      this.busyAction = "";
      this.render();
    }
  }

  async handleToggleBridge(record, enabled) {
    const hostPlatform = detectHostPlatform(this.status);
    const accepted = this.disclaimerDraft[record.channel] === true;
    const verdict = evaluateLocalBridgeToggle({
      channel: record.channel,
      enabled,
      disclaimerAccepted: accepted,
      disclaimerVersion: CURRENT_DISCLAIMER_VERSION,
      hostPlatform,
    });
    if (!verdict.ok) {
      this.banner = { tone: "danger", text: `${record.channel}: ${verdict.code}` };
      this.render();
      return;
    }
    if (!this.nativeMode) return;
    this.busyAction = `bridge:${record.channel}`;
    this.render();
    try {
      await this.invoke(DESKTOP_IPC_COMMANDS.TOGGLE_LOCAL_BRIDGE, {
        request: {
          channel: record.channel,
          enabled,
          disclaimer_accepted: accepted,
          disclaimer_version: CURRENT_DISCLAIMER_VERSION,
          accepted_by_principal_id: null,
          revoke_disclaimer_on_disable: !enabled && !accepted,
        },
      });
      await this.refresh();
    } catch (err) {
      this.banner = { tone: "danger", text: err instanceof Error ? err.message : String(err) };
      this.busyAction = "";
      this.render();
    }
  }

  render() {
    document.documentElement.lang = this.locale;
    document.title = this.t("settings.title");
    this.rootEl.textContent = "";

    const status = this.status;
    const activeRegion =
      this.regions.find((r) => r.region_id === status?.active_region_id) ?? this.regions[0] ?? null;
    const hostPlatform = detectHostPlatform(status);
    const endpointCheck = status
      ? validateDesktopEndpoint(status.workspace_url, {
          kind: "workspace",
          extraAllowedSuffixes: status.allowed_domain_suffixes ?? [],
        })
      : { ok: false };

    const header = el("header", { className: "topbar" }, [
      el("div", { className: "brand" }, [
        el("img", {
          src: "./brand-icon.svg",
          alt: this.t("app.productName"),
          className: "brand-logo",
          width: "32",
          height: "32",
        }),
        el("div", { className: "brand-text" }, [
          el("div", { className: "brand-title-row" }, [
            el("h1", { className: "brand-title", textContent: this.t("settings.title") }),
            el("span", { className: "pill pill-accent", textContent: `v${this.buildMeta.version}` }),
            el("span", {
              className: "pill pill-muted",
              textContent: this.t("app.modeCloudCollaborative"),
            }),
          ]),
          el("p", { className: "brand-subtitle", textContent: this.t("app.companionSubtitle") }),
        ]),
      ]),
      el("div", { className: "topbar-actions" }, [
        el("span", {
          className: `pill ${this.nativeMode ? "pill-ok" : "pill-warn"}`,
          textContent: this.t(this.nativeMode ? "app.runtimeModeNative" : "app.runtimeModePreview"),
        }),
        el(
          "div",
          { className: "segmented", role: "group", "aria-label": this.t("app.localeLabel") },
          SUPPORTED_LOCALES.map((code) =>
            el("button", {
              type: "button",
              className: `seg-btn${code === this.locale ? " active" : ""}`,
              textContent: LOCALE_LABELS[code] ?? code,
              onClick: () => this.setLocale(code),
            }),
          ),
        ),
        el("button", {
          type: "button",
          className: "btn btn-ghost",
          disabled: this.busyAction === "refresh",
          textContent: this.t("app.refreshStatusAction"),
          onClick: () => this.refresh(),
        }),
      ]),
    ]);

    const bannerNode = this.banner
      ? el("div", { className: `banner banner-${this.banner.tone}`, role: "status" }, [
          el("span", { textContent: this.banner.text }),
        ])
      : null;

    const heroCard = el("section", { className: "card hero-card" }, [
      el("div", { className: "hero-header" }, [
        el("div", { className: "hero-copy" }, [
          el("h2", {
            className: "hero-title",
            textContent: activeRegion?.display_name || status?.active_region_id || this.t("app.workspaceLoading"),
          }),
          el("p", { className: "muted", textContent: this.t("app.workspaceNativeHint") }),
        ]),
        el("button", {
          type: "button",
          className: "btn btn-primary btn-lg",
          disabled: !endpointCheck.ok || this.busyAction === "open_workspace",
          textContent:
            this.busyAction === "open_workspace"
              ? this.t("app.openingWorkspace")
              : this.t("app.openWorkspaceAction"),
          onClick: () => this.handleOpenWorkspace(),
        }),
      ]),
      el("div", { className: "region-bar" }, [
        el("span", { className: "field-label", textContent: this.t("app.regionLabel") }),
        el(
          "div",
          { className: "region-pills", role: "group", "aria-label": this.t("app.regionLabel") },
          this.regions.map((region) =>
            el("button", {
              type: "button",
              className: `region-pill${region.region_id === status?.active_region_id ? " active" : ""}`,
              disabled: Boolean(this.busyAction),
              textContent: `${region.display_name} (${region.region_id})`,
              onClick: () => this.handleSelectRegion(region.region_id),
            }),
          ),
        ),
      ]),
      !endpointCheck.ok && status
        ? el("div", {
            className: "banner banner-danger",
            textContent: this.t("app.workspaceEndpointBlocked"),
          })
        : null,
      el("dl", { className: "meta-grid" }, [
        el("div", { className: "meta-item" }, [
          el("dt", { textContent: this.t("app.activeEndpointLabel") }),
          el("dd", { className: "mono", textContent: status?.workspace_url || "-" }),
        ]),
        el("div", { className: "meta-item" }, [
          el("dt", { textContent: this.t("app.livekitEndpointLabel") }),
          el("dd", { className: "mono", textContent: status?.livekit_ws_url || "-" }),
        ]),
      ]),
    ]);

    const approvalsCard = el("section", { className: "card" }, [
      el("div", { className: "card-head" }, [
        el("h3", { textContent: this.t("approval.title") }),
        el("span", {
          className: `pill ${(status?.pending_approvals_count ?? 0) > 0 ? "pill-danger" : "pill-ok"}`,
          textContent: this.t("app.pendingApprovalsBadge", {
            count: status?.pending_approvals_count ?? 0,
          }),
        }),
      ]),
      el("p", { className: "muted", textContent: this.t("approval.description") }),
      el("dl", { className: "kv-row" }, [
        el("div", {}, [
          el("dt", { textContent: this.t("app.sandboxLabel") }),
          el("dd", { className: "mono", textContent: status?.sandbox_profile || "-" }),
        ]),
        el("div", {}, [
          el("dt", { textContent: this.t("app.backendLabel") }),
          el("dd", { className: "mono", textContent: status?.platform_backend || "-" }),
        ]),
      ]),
      this.approvals.length === 0
        ? el("div", { className: "empty-box", textContent: this.t("app.approvalsEmpty") })
        : el(
            "div",
            { className: "stack" },
            this.approvals.map((req) =>
              el("div", { className: "approval-item" }, [
                el("div", { className: "approval-meta" }, [
                  el("span", {
                    className: "pill pill-danger",
                    textContent: this.t(`approval.kind.${req.action_kind}`),
                  }),
                  el("span", { className: "mono small", textContent: req.request_id }),
                ]),
                el("p", { className: "approval-summary", textContent: req.action_summary }),
                el("p", { className: "mono small muted", textContent: req.target_resource }),
                el("div", { className: "btn-row" }, [
                  el("button", {
                    type: "button",
                    className: "btn btn-ghost",
                    disabled: Boolean(this.busyAction),
                    textContent: this.t("approval.denyAction"),
                    onClick: () => this.handleApprovalDecision(req, "deny"),
                  }),
                  el("button", {
                    type: "button",
                    className: "btn btn-danger",
                    disabled: Boolean(this.busyAction),
                    textContent: this.t("approval.approveOnceAction"),
                    onClick: () => this.handleApprovalDecision(req, "approve"),
                  }),
                ]),
              ]),
            ),
          ),
    ]);

    const bridgeCard = el("section", { className: "card", id: "desktop-settings-section" }, [
      el("div", { className: "card-head" }, [
        el("h3", { textContent: this.t("settings.bridgeSectionTitle") }),
        el("span", { className: "pill pill-muted", textContent: CURRENT_DISCLAIMER_VERSION }),
      ]),
      el("p", { className: "muted", textContent: this.t("settings.bridgeSectionDescription") }),
      el(
        "div",
        { className: "stack" },
        (status?.local_bridge_channels ?? []).map((record) => {
          const unsupported = record.channel === "personal_imessage" && hostPlatform !== "mac_os";
          const isActive = record.state === "ready" || record.state === "connected";
          const accepted = this.disclaimerDraft[record.channel] === true;
          const stateLabel = this.t(`app.bridgeState.${record.state}`);
          return el("div", { className: "subcard" }, [
            el("div", { className: "card-head" }, [
              el("strong", { textContent: this.t(`settings.bridgeChannel.${record.channel}`) }),
              el("span", {
                className: `pill ${isActive ? "pill-ok" : "pill-muted"}`,
                textContent: stateLabel,
              }),
            ]),
            unsupported
              ? el("p", {
                  className: "muted small",
                  textContent: this.t("settings.bridgeUnsupportedPlatform"),
                })
              : el("div", { className: "stack-sm" }, [
                  el("label", { className: "checkbox-row" }, [
                    el("input", {
                      type: "checkbox",
                      checked: accepted,
                      disabled: !this.nativeMode || Boolean(this.busyAction),
                      onChange: (ev) => {
                        this.disclaimerDraft[record.channel] = Boolean(ev.target.checked);
                        if (!ev.target.checked && isActive) {
                          this.handleToggleBridge(record, false);
                        } else {
                          this.render();
                        }
                      },
                    }),
                    el("span", {
                      className: "small",
                      textContent: this.t("settings.bridgeDisclaimerTitle"),
                    }),
                  ]),
                  el("div", { className: "btn-row" }, [
                    el("button", {
                      type: "button",
                      className: `btn ${isActive ? "btn-ghost" : "btn-secondary"}`,
                      disabled: !this.nativeMode || (!isActive && !accepted) || Boolean(this.busyAction),
                      textContent: isActive
                        ? this.t("app.bridgeState.disabled")
                        : this.t("app.bridgeState.ready"),
                      onClick: () => this.handleToggleBridge(record, !isActive),
                    }),
                  ]),
                ]),
          ]);
        }),
      ),
    ]);

    const offlineState = status?.offline_engine_state ?? { state: "not_installed" };
    const offlineInstalled = canToggleOfflineEngine(offlineState);
    const offlineEnabled = offlineState.state === "installed" && Boolean(offlineState.enabled);

    const offlineCard = el("section", { className: "card" }, [
      el("div", { className: "card-head" }, [
        el("h3", { textContent: this.t("settings.offlineSectionTitle") }),
        el("span", {
          className: `pill ${offlineInstalled ? "pill-ok" : "pill-muted"}`,
          textContent: this.t(`settings.offlineState.${offlineState.state}`),
        }),
      ]),
      el("p", { className: "muted", textContent: this.t("settings.offlineSectionDescription") }),
      el("p", { className: "small muted", textContent: this.t("settings.offlineSwitchDescription") }),
      el("div", { className: "btn-row" }, [
        el("button", {
          type: "button",
          className: "btn btn-secondary",
          disabled: !this.nativeMode || !offlineInstalled || Boolean(this.busyAction),
          textContent: this.t("settings.offlineSwitchTitle"),
          onClick: () => this.handleToggleOfflineEngine(!offlineEnabled),
        }),
      ]),
    ]);

    const updaterCard = el("section", { className: "card" }, [
      el("div", { className: "card-head" }, [
        el("h3", { textContent: this.t("app.updaterSectionTitle") }),
        el("span", { className: "pill pill-ok", textContent: this.t("app.updaterMinisignStatus") }),
      ]),
      el("dl", { className: "meta-grid single-col" }, [
        el("div", { className: "meta-item" }, [
          el("dt", { textContent: this.t("app.updaterVersionLabel") }),
          el("dd", {
            className: "mono",
            textContent: `${this.buildMeta.version} (${status?.bundle_id || APP_BUNDLE_ID})`,
          }),
        ]),
        el("div", { className: "meta-item" }, [
          el("dt", { textContent: this.t("app.updaterEndpointLabel") }),
          el("dd", { className: "mono", textContent: activeRegion?.updater_manifest_url || "-" }),
        ]),
        el("div", { className: "meta-item" }, [
          el("dt", { textContent: this.t("app.allowedSuffixesLabel") }),
          el("dd", {
            className: "mono",
            textContent: (status?.allowed_domain_suffixes ?? []).join(", ") || "-",
          }),
        ]),
      ]),
    ]);

    const diag = this.diagnostics;
    const diagHealth = diag?.overall_health ?? (endpointCheck.ok ? "healthy" : "action_required");
    const diagEndpoints = diag?.endpoint_guard?.endpoints ?? [];
    const diagValidCount = diagEndpoints.filter((ep) => ep.policy_valid).length;
    const diagReadyBridges = (diag?.local_bridges ?? []).filter((b) => b.ready_for_outbound).length;
    const trayPreview = buildTrayMenuModel(this.locale, true);

    const diagnosticsCard = el("section", { className: "card", id: "desktop-diagnostics-section" }, [
      el("div", { className: "card-head" }, [
        el("h3", { textContent: this.t("diagnostics.title") }),
        el("span", {
          className: `pill ${diagHealth === "healthy" ? "pill-ok" : diagHealth === "degraded" ? "pill-warn" : "pill-danger"}`,
          textContent: this.t(`diagnostics.health.${diagHealth}`),
        }),
      ]),
      el("p", { className: "muted", textContent: this.t("diagnostics.description") }),
      el("dl", { className: "meta-grid" }, [
        el("div", { className: "meta-item" }, [
          el("dt", { textContent: this.t("diagnostics.endpointsLabel") }),
          el("dd", {
            className: "mono",
            textContent: diag ? `${diagValidCount}/${diagEndpoints.length}` : "-",
          }),
        ]),
        el("div", { className: "meta-item" }, [
          el("dt", { textContent: this.t("diagnostics.bridgesLabel") }),
          el("dd", {
            className: "mono",
            textContent: diag ? `${diagReadyBridges}/${(diag.local_bridges ?? []).length}` : "-",
          }),
        ]),
        el("div", { className: "meta-item" }, [
          el("dt", { textContent: this.t("diagnostics.sandboxLabel") }),
          el("dd", {
            className: "mono",
            textContent: diag?.workspace_sandbox
              ? `${diag.workspace_sandbox.existing_non_symlink_root_count}/${diag.workspace_sandbox.configured_root_count}`
              : "-",
          }),
        ]),
        el("div", { className: "meta-item" }, [
          el("dt", { textContent: this.t("diagnostics.trayLocaleLabel") }),
          el("dd", {
            className: "mono",
            textContent: `${trayPreview.locale} (${trayPreview.items.length})`,
          }),
        ]),
      ]),
      el("p", { className: "small muted", textContent: this.t("diagnostics.zeroSecretsHint") }),
      el("div", { className: "btn-row" }, [
        el("button", {
          type: "button",
          className: "btn btn-secondary",
          disabled: this.busyAction === "diagnostics",
          textContent: this.t("diagnostics.runAction"),
          onClick: () => this.runDiagnostics(),
        }),
      ]),
    ]);

    const layout = el("div", { className: "shell" }, [
      header,
      el("main", { className: "main-content" }, [
        bannerNode,
        heroCard,
        el("div", { className: "cards-grid" }, [
          approvalsCard,
          bridgeCard,
          offlineCard,
          updaterCard,
          diagnosticsCard,
        ]),
      ]),
    ]);

    this.rootEl.appendChild(layout);
  }
}

async function boot() {
  const rootEl = document.getElementById("root");
  if (!rootEl) return;
  try {
    const [i18nCatalogs, buildMeta] = await Promise.all([
      fetchJsonAsset("./i18n.json"),
      fetchJsonAsset("./build-meta.json"),
    ]);
    const app = new CompanionApp(rootEl, i18nCatalogs, buildMeta);
    await app.refresh();
  } catch (err) {
    rootEl.textContent = `OneSay Desktop failed to initialize: ${err instanceof Error ? err.message : String(err)}`;
  }
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot, { once: true });
  } else {
    boot();
  }
}
