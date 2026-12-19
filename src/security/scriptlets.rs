/// Generates the hardened pre-document initialization JavaScript injected via CEF
/// `SentryRenderHandler::on_context_created` before page scripts run.
///
/// Includes:
/// 1. Auth/Checkout/CAPTCHA safe guard (`isAuthSafe`) keeping sign-ins and payments untouched.
/// 2. Full YouTube Ad-JSON/XHR/Fetch Pruner (`adPlacements`, `playerAds`, `adSlots`, enforcement popups),
///    safe player mute-state restore on ad skip, empty home/search/watch wrapper collapse, and Shorts toggle.
/// 3. Universal empty ad-slot & parent-wrapper collapse (`requestAnimationFrame` MutationObserver)
///    eliminating blank gaps without harming real articles or layouts.
/// 4. Anti-adblock defuser: non-throwing functional API stubs, bait offsetHeight protection,
///    timer/interval neutralization, and CMP/adblock wall scroll-lock rescue.
/// 5. Zero-Telemetry Cookie & Beacon Firewall preserving functional/consent cookies (`OptanonConsent`,
///    `SOCS`, `euconsent-v2`, session tokens) while dropping tracking cookies and beacons.
#[allow(clippy::too_many_arguments)]
pub fn build_document_init_script(
    anti_adblock: bool,
    cookie_banner_blocking: bool,
    fingerprint_protection: bool,
    youtube_hide_shorts: bool,
    zero_telemetry_cookies: bool,
    strict_anti_ip_mode: bool,
    pii_leak_guard: bool,
    pii_guard_token: &str,
) -> String {
    let pii_guard_token_json =
        serde_json::to_string(pii_guard_token).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        r#"
(function() {{
    'use strict';
    if (window.__doomShieldInitialized) return;
    window.__doomShieldInitialized = true;

    const host = (location && location.hostname ? location.hostname : '').toLowerCase().replace(/\.+$/, '');
    const AUTH_SAFE = [
        'accounts.google.com', 'myaccount.google.com', 'accounts.youtube.com', 'apis.google.com',
        'oauth2.googleapis.com', 'clients6.google.com', 'gds.google.com', 'ssl.gstatic.com', 'www.gstatic.com',
        'login.microsoftonline.com', 'login.live.com', 'account.live.com', 'login.microsoft.com',
        'login.windows.net', 'b2clogin.com', 'appleid.apple.com', 'idmsa.apple.com', 'gsa.apple.com',
        'github.com', 'gitlab.com', 'id.atlassian.com', 'signin.aws.amazon.com', 'cognito-idp.amazonaws.com',
        'login.yahoo.com', 'api.login.yahoo.com', 'auth0.com', 'okta.com', 'oktapreview.com',
        'duosecurity.com', 'pingidentity.com', 'onelogin.com', 'clerk.com', 'clerk.dev', 'auth.wikimedia.org',
        'discord.com', 'discordapp.com', 'id.twitch.tv', 'oauth.reddit.com', 'accounts.spotify.com',
        'login.steampowered.com', 'store.steampowered.com', 'stripe.com', 'paypal.com',
        'paypalobjects.com', 'js.stripe.com', 'checkout.stripe.com',
        'braintreegateway.com', 'adyen.com', 'razorpay.com', 'payu.in', 'cashfree.com', 'plaid.com',
        'venmo.com', 'pay.amazon.com', 'signin.amazon.com', 'challenges.cloudflare.com',
        'turnstile.cloudflare.com', 'hcaptcha.com', 'newassets.hcaptcha.com', 'recaptcha.net',
        'arkoselabs.com', 'funcaptcha.com',
        'api.x.com', 'api.twitter.com', 'abs.twimg.com', 'pbs.twimg.com', 'ton.twimg.com'
    ];
    const isSafeAuthHost = (h) => !!h && AUTH_SAFE.some(d => h === d || h.endsWith('.' + d));
    const isAuthSafe = isSafeAuthHost(host);
    const isCurrentAuthFlow = () => isAuthSafe || /\/(login|log-in|signin|sign-in|signup|sign-up|register|auth|oauth|sso|saml|oidc|2fa|mfa|challenge|checkpoint|verify|checkout|account|onboarding|i\/flow|session)/i.test((location && location.pathname) || '');
    const isLoginPath = isCurrentAuthFlow();
    const isYouTube = host === 'youtube.com' || host.endsWith('.youtube.com') || host === 'youtu.be' || host === 'youtube-nocookie.com';

    const ANTI_ADBLOCK = {anti_adblock};
    const COOKIE_BLOCK = {cookie_banner_blocking};
    const FP_PROTECT = {fingerprint_protection};
    let YT_HIDE_SHORTS = {youtube_hide_shorts};
    const ZERO_TELEMETRY = {zero_telemetry_cookies};
    const STRICT_ANTI_IP = {strict_anti_ip_mode};
    const PII_LEAK_GUARD = {pii_leak_guard};
    const GUARD_PREFIX = '[DOOM-GUARD:' + {pii_guard_token_json} + '] ';

    // 0. YouTube Ad-JSON/XHR Pruner, Safe Ad-Playback Recovery, Blank Box Collapse, & Live Shorts Toggle
    if (isYouTube) {{
        window.__doomSetHideShorts = function(hide) {{
            YT_HIDE_SHORTS = !!hide;
            try {{
                let st = document.getElementById('__doom_yt_shorts');
                if (YT_HIDE_SHORTS) {{
                    if (!st) {{
                        st = document.createElement('style');
                        st.id = '__doom_yt_shorts';
                        (document.head || document.documentElement).appendChild(st);
                    }}
                    st.textContent = `
                        ytd-reel-shelf-renderer,
                        ytm-reel-shelf-renderer,
                        ytd-rich-shelf-renderer[is-shorts],
                        ytd-rich-section-renderer:has(ytd-rich-shelf-renderer[is-shorts]),
                        ytd-rich-section-renderer:has(ytd-reel-shelf-renderer),
                        ytd-rich-item-renderer:has(a[href^="/shorts/"]),
                        ytd-video-renderer:has(a[href^="/shorts/"]),
                        grid-shelf-view-model:has(a[href^="/shorts/"]),
                        ytd-guide-entry-renderer:has(a[title="Shorts"]),
                        ytd-mini-guide-entry-renderer:has(a[title="Shorts"]),
                        yt-chip-cloud-chip-renderer:has([title="Shorts"]),
                        a[title="Shorts"] {{
                            display: none !important;
                        }}
                    `;
                }} else if (st) {{
                    st.textContent = '';
                }}
            }} catch (_) {{}}
        }};

        if (ANTI_ADBLOCK) {{
            const AD_KEYS = ['adPlacements', 'playerAds', 'adSlots', 'adBreakHeartbeatParams', 'adBreaks'];
            const pruneYtAds = (obj, depth = 0) => {{
                if (!obj || typeof obj !== 'object' || depth > 8) return obj;
                try {{
                    if (Array.isArray(obj)) {{
                        for (let i = obj.length - 1; i >= 0; i--) {{
                            const it = obj[i];
                            if (it && typeof it === 'object' && (
                                'adSlotRenderer' in it ||
                                'inFeedAdLayoutRenderer' in it ||
                                'promotedSparklesWebRenderer' in it ||
                                'promotedSparklesTextSearchRenderer' in it ||
                                'statementBannerRenderer' in it ||
                                'bannerPromoRenderer' in it
                            )) {{
                                obj.splice(i, 1);
                            }} else {{
                                pruneYtAds(it, depth + 1);
                            }}
                        }}
                        return obj;
                    }}
                    for (const k of AD_KEYS) {{
                        if (k in obj) delete obj[k];
                    }}
                    if (obj.auxiliaryUi && obj.auxiliaryUi.messageRenderers && obj.auxiliaryUi.messageRenderers.enforcementMessageViewModel) {{
                        delete obj.auxiliaryUi.messageRenderers.enforcementMessageViewModel;
                    }}
                    if (obj.openPopupAction && obj.openPopupAction.popup && obj.openPopupAction.popup.enforcementMessageViewModel) {{
                        delete obj.openPopupAction;
                    }}
                    for (const nested of ['playerResponse', 'response', 'contents', 'onResponseReceivedActions', 'onResponseReceivedEndpoints', 'twoColumnWatchNextResults', 'secondaryResults']) {{
                        if (obj[nested] && typeof obj[nested] === 'object') {{
                            pruneYtAds(obj[nested], depth + 1);
                        }}
                    }}
                }} catch (_) {{}}
                return obj;
            }};

            for (const prop of ['ytInitialPlayerResponse', 'ytInitialData']) {{
                try {{
                    let backing = undefined;
                    Object.defineProperty(window, prop, {{
                        configurable: true,
                        get: () => backing,
                        set: (v) => {{ backing = pruneYtAds(v); }}
                    }});
                }} catch (_) {{}}
            }}

            try {{
                const origParse = JSON.parse;
                JSON.parse = function(text) {{
                    const res = origParse.apply(this, arguments);
                    if (typeof text === 'string' && text.length > 350 &&
                        (text.indexOf('adPlacements') !== -1 || text.indexOf('playerAds') !== -1 ||
                         text.indexOf('adSlots') !== -1 || text.indexOf('adSlotRenderer') !== -1 ||
                         text.indexOf('enforcementMessageViewModel') !== -1)) {{
                        return pruneYtAds(res);
                    }}
                    return res;
                }};
            }} catch (_) {{}}

            try {{
                const origJson = Response.prototype.json;
                Response.prototype.json = function() {{
                    const url = this.url || '';
                    const p = origJson.apply(this, arguments);
                    if (url.indexOf('/youtubei/v1/') !== -1) {{
                        return p.then(data => pruneYtAds(data));
                    }}
                    return p;
                }};
                const origText = Response.prototype.text;
                Response.prototype.text = function() {{
                    const url = this.url || '';
                    const p = origText.apply(this, arguments);
                    if (url.indexOf('/youtubei/v1/') !== -1) {{
                        return p.then(txt => {{
                            if (txt && txt.length > 350 && (txt.indexOf('adPlacements') !== -1 || txt.indexOf('playerAds') !== -1 || txt.indexOf('adSlots') !== -1)) {{
                                try {{
                                    return JSON.stringify(pruneYtAds(JSON.parse(txt)));
                                }} catch (_) {{}}
                            }}
                            return txt;
                        }});
                    }}
                    return p;
                }};
            }} catch (_) {{}}
        }}

        const injectYtCss = () => {{
            try {{
                if (ANTI_ADBLOCK && !document.getElementById('__doom_yt_adblock')) {{
                    const st = document.createElement('style');
                    st.id = '__doom_yt_adblock';
                    st.textContent = `
                        ytd-rich-item-renderer:has(ytd-ad-slot-renderer),
                        ytd-rich-item-renderer:has(ytd-in-feed-ad-layout-renderer),
                        ytd-rich-item-renderer:has(ytd-display-ad-renderer),
                        ytd-rich-item-renderer:has(ytd-promoted-sparkles-web-renderer),
                        ytd-rich-section-renderer:has(ytd-ad-slot-renderer),
                        ytd-rich-section-renderer:has(ytd-statement-banner-renderer),
                        ytd-rich-section-renderer:has(ytd-banner-promo-renderer),
                        ytd-grid-video-renderer:has(ytd-ad-slot-renderer),
                        ytd-compact-video-renderer:has(ytd-ad-slot-renderer),
                        tp-yt-paper-dialog:has(ytd-enforcement-message-view-model),
                        ytd-enforcement-message-view-model,
                        ytd-ad-slot-renderer,
                        ytm-promoted-sparkles-web-renderer,
                        ad-slot-renderer,
                        ytd-in-feed-ad-layout-renderer,
                        ytd-banner-promo-renderer,
                        ytd-statement-banner-renderer,
                        ytd-promoted-sparkles-web-renderer,
                        ytd-promoted-sparkles-text-search-renderer,
                        ytd-search-pyv-renderer,
                        ytd-display-ad-renderer,
                        ytd-companion-slot-renderer,
                        ytd-action-companion-ad-renderer,
                        ytd-player-legacy-desktop-watch-ads-renderer,
                        ytd-survey-renderer,
                        ytmusic-mealbar-promo-renderer,
                        #masthead-ad,
                        #player-ads,
                        .ytp-ad-module,
                        .ytp-ad-overlay-container,
                        .ytp-ad-image-overlay,
                        .ytp-ad-action-interstitial,
                        .ytp-ad-survey {{ display: none !important; height: 0 !important; min-height: 0 !important; margin: 0 !important; padding: 0 !important; }}
                    `;
                    (document.head || document.documentElement).appendChild(st);
                }}
                window.__doomSetHideShorts(YT_HIDE_SHORTS);
            }} catch (_) {{}}
        }};

        let savedPrevMuted = null;
        const scrubYtGridAndPlayer = () => {{
            try {{
                injectYtCss();
                if (!ANTI_ADBLOCK) return;

                document.querySelectorAll('ytd-ad-slot-renderer, ytd-in-feed-ad-layout-renderer, ytd-display-ad-renderer, ad-slot-renderer').forEach(ad => {{
                    const card = ad.closest('ytd-rich-item-renderer, ytd-rich-section-renderer, ytd-grid-video-renderer, ytd-compact-video-renderer');
                    if (card) card.style.setProperty('display', 'none', 'important');
                }});

                const enforcementDlg = document.querySelector('tp-yt-paper-dialog ytd-enforcement-message-view-model, ytd-enforcement-message-view-model');
                if (enforcementDlg) {{
                    const dlg = enforcementDlg.closest('tp-yt-paper-dialog');
                    if (dlg) dlg.remove();
                    else enforcementDlg.remove();
                    document.querySelectorAll('tp-yt-iron-overlay-backdrop').forEach(b => b.remove());
                    const v = document.querySelector('.html5-video-player video');
                    if (v && v.paused) v.play().catch(() => {{}});
                }}

                const player = document.querySelector('.html5-video-player');
                const video = player ? player.querySelector('video') : null;
                if (player && (player.classList.contains('ad-showing') || player.classList.contains('ad-interrupting'))) {{
                    if (video) {{
                        if (savedPrevMuted === null) savedPrevMuted = video.muted;
                        video.muted = true;
                        if (Number.isFinite(video.duration) && video.duration > 0 && video.duration < 1800) {{
                            video.currentTime = video.duration;
                        }}
                    }}
                    for (const sel of ['.ytp-ad-skip-button', '.ytp-skip-ad-button', '.ytp-ad-skip-button-modern', 'button[id^="skip-button"]']) {{
                        const btn = document.querySelector(sel);
                        if (btn) btn.click();
                    }}
                }} else if (video && savedPrevMuted !== null) {{
                    video.muted = savedPrevMuted;
                    savedPrevMuted = null;
                }}
            }} catch (_) {{}}
        }};

        const startYtObserver = () => {{
            scrubYtGridAndPlayer();
            try {{
                if (window.__doomYtObs) return;
                let timer = 0;
                const schedule = () => {{
                    if (timer) return;
                    timer = setTimeout(() => {{
                        timer = 0;
                        requestAnimationFrame(scrubYtGridAndPlayer);
                    }}, 180);
                }};
                const obs = new MutationObserver((muts) => {{
                    for (let i = 0; i < muts.length; i++) {{
                        const m = muts[i];
                        if (m.type === 'attributes' && m.target && m.target.classList && m.target.classList.contains('html5-video-player')) {{
                            scrubYtGridAndPlayer();
                            return;
                        }}
                    }}
                    schedule();
                }});
                obs.observe(document.documentElement, {{ childList: true, subtree: true, attributes: true, attributeFilter: ['class'] }});
                window.__doomYtObs = obs;
            }} catch (_) {{}}
        }};

        if (document.readyState === 'loading') {{
            document.addEventListener('DOMContentLoaded', startYtObserver, {{ once: true }});
        }} else {{
            startYtObserver();
        }}
        window.addEventListener('yt-navigate-finish', scrubYtGridAndPlayer);
        window.addEventListener('yt-page-data-updated', scrubYtGridAndPlayer);
    }}

    // 1. Zero-Telemetry Privacy Signal (HTTP wire cookie firewall lives natively in CEF SentryCookieFilter
    //    so Document.prototype.cookie remains 100% native and never triggers SPA / anti-bot tamper failures)
    if (ZERO_TELEMETRY && !isCurrentAuthFlow()) {{
        try {{
            Object.defineProperty(navigator, 'globalPrivacyControl', {{
                get: () => true,
                configurable: true
            }});
        }} catch (_) {{}}
    }}

    // 2. Anti-Adblock Defuser (non-invasive variable stubs without mutating Function/setTimeout/offsetHeight prototypes)
    if (ANTI_ADBLOCK && !isCurrentAuthFlow()) {{
        try {{
            const setConst = (name, val) => {{
                try {{
                    Object.defineProperty(window, name, {{
                        get: () => val,
                        set: () => {{}},
                        configurable: true,
                        enumerable: false
                    }});
                }} catch (_) {{}}
            }};

            setConst('canRunAds', true);
            setConst('isAdBlockActive', false);
            setConst('adblockDetected', false);
            setConst('adBlockDetected', false);
            setConst('noAdBlock', true);

            const makeBabStub = () => {{
                const api = {{
                    onDetected: () => api,
                    onNotDetected: (fn) => {{ if (typeof fn === 'function') setTimeout(() => fn(false), 1); return api; }},
                    on: (det, fn) => {{ if (!det && typeof fn === 'function') setTimeout(fn, 1); return api; }},
                    setOption: () => api,
                    check: () => false,
                    emitEvent: () => api,
                    clearEvent: () => api
                }};
                return api;
            }};
            const bab = makeBabStub();
            ['fuckAdBlock', 'blockAdBlock', 'sniffAdBlock'].forEach(k => {{
                if (!window[k]) setConst(k, bab);
            }});
            if (!window.BlockAdBlock) window.BlockAdBlock = function() {{ return bab; }};
            if (!window.FuckAdBlock) window.FuckAdBlock = function() {{ return bab; }};

            if (!window.adsbygoogle) {{
                const q = [];
                q.loaded = true;
                q.push = function(cfg) {{
                    try {{ if (cfg && typeof cfg.callback === 'function') setTimeout(cfg.callback, 0); }} catch (_) {{}}
                    return 0;
                }};
                window.adsbygoogle = q;
            }}

            if (!window.__tcfapi) {{
                window.__tcfapi = function(cmd, ver, cb) {{
                    if (typeof cb === 'function') {{
                        try {{ cb({{ tcString: '', tcfPolicyVersion: 2, gdprApplies: false, cmpLoaded: true, cmpStatus: 'loaded', eventStatus: 'tcloaded' }}, true); }} catch (_) {{}}
                    }}
                }};
            }}
        }} catch (_) {{}}
    }}

    // 3. Universal Empty Ad-Space & Parent Wrapper Collapse (Zero Blank Gaps)
    if (ANTI_ADBLOCK && !isCurrentAuthFlow() && !isYouTube) {{
        const AD_SLOT_SELECTORS = [
            'ins.adsbygoogle',
            '.google-auto-placed',
            '[id^="div-gpt-ad"]',
            '[id^="google_ads_iframe"]',
            '[id^="aswift_"]',
            '[data-google-query-id]',
            '.trc_rbox_container',
            '#taboola-below-article-thumbnails',
            '.OUTBRAIN',
            '[data-widget-id^="FMS"]',
            '.mgbox',
            '[class*="sticky-ad" i]',
            '[id*="sticky-ad" i]'
        ];

        const AD_SLOT_QUERY = AD_SLOT_SELECTORS.join(',');
        const collapseEmptyAdSlots = () => {{
            try {{
                if (window.__doomGenerichide) return;
                if (!document.getElementById('__doom_collapse_ads')) {{
                    const st = document.createElement('style');
                    st.id = '__doom_collapse_ads';
                    st.textContent = AD_SLOT_QUERY +
                        ' {{ display: none !important; height: 0 !important; min-height: 0 !important; max-height: 0 !important; aspect-ratio: auto !important; margin: 0 !important; padding: 0 !important; overflow: hidden !important; }}';
                    (document.head || document.documentElement).appendChild(st);
                }}

                document.querySelectorAll(AD_SLOT_QUERY).forEach(node => {{
                    if (node.__doomCollapsed) return;
                    node.__doomCollapsed = true;
                    let cur = node.parentElement;
                    for (let depth = 0; cur && depth < 3; depth++) {{
                        const tag = cur.tagName;
                        if (!tag || /^(BODY|HTML|MAIN|ARTICLE|NAV|HEADER|FOOTER|FORM|TABLE|UL|OL)$/i.test(tag)) break;
                        if (cur.querySelector('article, main, video, h1, h2, h3, input, textarea')) break;
                        const txt = (cur.innerText || '').trim();
                        if (txt.length > 36 && !/^(advertisement|sponsored|ad)$/i.test(txt)) break;
                        if (cur.children.length > 2) break;
                        cur.style.setProperty('display', 'none', 'important');
                        cur.style.setProperty('height', '0', 'important');
                        cur.style.setProperty('min-height', '0', 'important');
                        cur.style.setProperty('aspect-ratio', 'auto', 'important');
                        cur.style.setProperty('margin', '0', 'important');
                        cur.style.setProperty('padding', '0', 'important');
                        cur = cur.parentElement;
                    }}
                }});
            }} catch (_) {{}}
        }};

        const startAdCollapseObserver = () => {{
            collapseEmptyAdSlots();
            try {{
                if (window.__doomAdObs) return;
                let timer = 0;
                const obs = new MutationObserver(() => {{
                    if (timer) return;
                    timer = setTimeout(() => {{
                        timer = 0;
                        requestAnimationFrame(collapseEmptyAdSlots);
                    }}, 220);
                }});
                obs.observe(document.documentElement, {{ childList: true, subtree: true }});
                window.__doomAdObs = obs;
            }} catch (_) {{}}
        }};

        if (document.readyState === 'loading') {{
            document.addEventListener('DOMContentLoaded', startAdCollapseObserver, {{ once: true }});
        }} else {{
            startAdCollapseObserver();
        }}
    }}

    // 4. Smart Cookie Banner & Anti-Adblock Wall Sweeper (skipped dynamically on auth/login/captcha flows)
    if (COOKIE_BLOCK && !isCurrentAuthFlow()) {{
        const CMP_SELECTORS = [
            '#onetrust-banner-sdk', '#onetrust-consent-sdk', '.onetrust-pc-dark-filter',
            '#CybotCookiebotDialog', '#CybotCookiebotDialogBodyUnderlay',
            '.fc-consent-root', '.fc-dialog-overlay', '.fc-ab-root',
            '#qc-cmp2-container', '.qc-cmp2-container',
            '#didomi-host', '.didomi-popup-container', '.didomi-popup-backdrop',
            '#usercentrics-root', '#truste-consent-track',
            '[id^="sp_message_container"]', '[class*="sp_message_container"]',
            '.cc-window', '.cc-banner', '#cookie-law-info-bar',
            '[id*="cookie-banner" i]', '[id*="cookie-consent" i]',
            '[class*="cookie-banner" i]', '[class*="cookie-consent" i]',
            '[aria-label*="cookie" i][role="dialog"]',
            '[class*="adblock-modal" i]', '[id*="adblock-modal" i]',
            '.tp-modal', '.tp-backdrop'
        ];

        const REJECT_BTN_SELECTORS = [
            '#onetrust-reject-all-handler',
            '#CybotCookiebotDialogBodyButtonDecline',
            '[data-testid="uc-deny-all-button"]',
            '#didomi-notice-disagree-button',
            '.fc-cta-do-not-consent',
            '.qc-cmp2-summary-buttons button[mode="secondary"]'
        ];

        const LOCK_CLASSES = ['noscroll', 'no-scroll', 'modal-open', 'sp-message-open', 'didomi-popup-open', 'fc-ab-open', 'tp-modal-open'];

        const CMP_QUERY = CMP_SELECTORS.join(',');
        const REJECT_QUERY = REJECT_BTN_SELECTORS.join(',');

        const injectHideStyle = () => {{
            try {{
                if (document.getElementById('__doom_cmp_style')) return;
                const style = document.createElement('style');
                style.id = '__doom_cmp_style';
                style.textContent = CMP_QUERY +
                    ' {{ display: none !important; visibility: hidden !important; opacity: 0 !important; pointer-events: none !important; }}';
                (document.head || document.documentElement).appendChild(style);
            }} catch (_) {{}}
        }};

        let clickedReject = false;
        const sweepOverlays = () => {{
            try {{
                if (isCurrentAuthFlow()) return;
                if (!clickedReject) {{
                    const btn = document.querySelector(REJECT_QUERY);
                    if (btn) {{
                        btn.click();
                        clickedReject = true;
                    }}
                }}
                injectHideStyle();
                let removed = false;
                document.querySelectorAll(CMP_QUERY).forEach(el => {{
                    if (!el.__doomCmpHidden) {{
                        el.__doomCmpHidden = true;
                        el.style.setProperty('display', 'none', 'important');
                        el.style.setProperty('pointer-events', 'none', 'important');
                        removed = true;
                    }}
                }});
                const html = document.documentElement;
                const body = document.body;
                const hasLockCls = (el) => el && LOCK_CLASSES.some(c => el.classList.contains(c));
                if (removed || hasLockCls(html) || hasLockCls(body)) {{
                    if (html) {{
                        LOCK_CLASSES.forEach(c => html.classList.remove(c));
                        if (getComputedStyle(html).overflow === 'hidden') html.style.setProperty('overflow', 'auto', 'important');
                    }}
                    if (body) {{
                        LOCK_CLASSES.forEach(c => body.classList.remove(c));
                        if (getComputedStyle(body).overflow === 'hidden') {{
                            body.style.setProperty('overflow', 'auto', 'important');
                            body.style.setProperty('position', 'static', 'important');
                        }}
                        if (getComputedStyle(body).pointerEvents === 'none') {{
                            body.style.setProperty('pointer-events', 'auto', 'important');
                        }}
                        body.style.setProperty('filter', 'none', 'important');
                    }}
                    document.querySelectorAll('[inert]').forEach(el => {{
                        if (el.tagName === 'MAIN' || el.id === 'app' || el.id === 'root' || el.contains(document.querySelector('article'))) {{
                            el.removeAttribute('inert');
                        }}
                    }});
                }}
            }} catch (_) {{}}
        }};

        const startCmpObserver = () => {{
            sweepOverlays();
            try {{
                if (window.__doomCmpObs) return;
                let timer = 0;
                const obs = new MutationObserver(() => {{
                    if (timer) return;
                    timer = setTimeout(() => {{
                        timer = 0;
                        requestAnimationFrame(sweepOverlays);
                    }}, 250);
                }});
                obs.observe(document.documentElement, {{ childList: true, subtree: true }});
                window.__doomCmpObs = obs;
            }} catch (_) {{}}
        }};

        if (document.readyState === 'loading') {{
            document.addEventListener('DOMContentLoaded', startCmpObserver, {{ once: true }});
        }} else {{
            startCmpObserver();
        }}
        window.addEventListener('load', sweepOverlays, {{ once: true }});
    }}

    // 5 & 6. Intelligent Anti-IP (IPv4/IPv6/WebRTC/mDNS), Peripheral Hardware Lock,
    //        Device Fingerprint Normalization & Same-Origin Iframe Prototype Guard
    const __doomDocSeed = (() => {{
        try {{
            const a = new Uint32Array(1);
            if (window.crypto && crypto.getRandomValues) crypto.getRandomValues(a);
            else a[0] = (Math.random() * 0xffffffff) >>> 0;
            return a[0] || 0x9e3779b9;
        }} catch (_) {{
            return 0x9e3779b9;
        }}
    }})();
    const __doomIsCaptchaHost = (() => {{
        const _h = (location.hostname || '').toLowerCase();
        return (
            _h === 'challenges.cloudflare.com' ||
            _h.endsWith('.hcaptcha.com') || _h === 'hcaptcha.com' ||
            _h.endsWith('.recaptcha.net') || _h === 'recaptcha.net' ||
            _h.endsWith('.arkoselabs.com') || _h.endsWith('.funcaptcha.com') ||
            (location.pathname || '').toLowerCase().includes('/recaptcha/')
        );
    }})();
    const __doomPatchedWindows = new WeakSet();
    let __doomMediaGranted = false;

    const patchWindowShields = (win) => {{
        if (!win) return;
        try {{
            if (__doomPatchedWindows.has(win)) return;
            __doomPatchedWindows.add(win);
        }} catch (_) {{
            return;
        }}

        // 5a. Window Name Isolation
        if (FP_PROTECT && !isCurrentAuthFlow() && win === window) {{
            try {{
                if (!document.referrer || new URL(document.referrer).origin !== location.origin) {{
                    win.name = '';
                }}
            }} catch (_) {{}}
        }}

        // 5b. Subtle Per-Document Canvas Fingerprint Noise (skips OAuth/CAPTCHA & tiny canvases)
        if (FP_PROTECT && !isCurrentAuthFlow() && !__doomIsCaptchaHost) {{
            try {{
                const doc = win.document;
                if (doc && win.HTMLCanvasElement && win.CanvasRenderingContext2D) {{
                    const applyNoise = (imgData) => {{
                        if (!imgData || !imgData.data || imgData.width < 16 || imgData.height < 16) return imgData;
                        const d = imgData.data;
                        const len = d.length;
                        const totalPx = len >> 2;
                        let s = (__doomDocSeed ^ Math.imul(imgData.width, 73856093) ^ Math.imul(imgData.height, 19349663)) >>> 0;
                        const target = Math.min(8, Math.max(4, totalPx >> 10));
                        let modified = 0;
                        for (let attempt = 0; attempt < 192 && modified < target; attempt++) {{
                            s = (Math.imul(s ^ (s >>> 15), 2246822507) ^ (s >>> 13)) >>> 0;
                            const px = s % totalPx;
                            const base = px << 2;
                            if (d[base + 3] === 0) continue;
                            const ch = (s >>> 2) % 3;
                            const delta = (s & 1) ? 1 : -1;
                            const v = d[base + ch] + delta;
                            d[base + ch] = v < 0 ? 1 : (v > 255 ? 254 : v);
                            modified++;
                        }}
                        if (modified === 0) {{
                            for (let base = 0; base < len; base += 4) {{
                                if (d[base + 3] > 0) {{
                                    const ch = __doomDocSeed % 3;
                                    const v = d[base + ch] + ((__doomDocSeed & 1) ? 1 : -1);
                                    d[base + ch] = v < 0 ? 1 : (v > 255 ? 254 : v);
                                    break;
                                }}
                            }}
                        }}
                        return imgData;
                    }};
                    const origGetImageData = win.CanvasRenderingContext2D.prototype.getImageData;
                    const origToDataURL = win.HTMLCanvasElement.prototype.toDataURL;
                    const origToBlob = win.HTMLCanvasElement.prototype.toBlob;
                    const cloneNoised = (canvas) => {{
                        if (!canvas || canvas.width < 16 || canvas.height < 16) return null;
                        const tmp = doc.createElement('canvas');
                        tmp.width = canvas.width;
                        tmp.height = canvas.height;
                        const tctx = tmp.getContext('2d');
                        if (!tctx) return null;
                        tctx.drawImage(canvas, 0, 0);
                        const id = origGetImageData.call(tctx, 0, 0, tmp.width, tmp.height);
                        applyNoise(id);
                        tctx.putImageData(id, 0, 0);
                        return tmp;
                    }};
                    Object.defineProperty(win.CanvasRenderingContext2D.prototype, 'getImageData', {{
                        configurable: true,
                        writable: true,
                        value: function() {{
                            const res = origGetImageData.apply(this, arguments);
                            try {{ return applyNoise(res); }} catch (_) {{ return res; }}
                        }}
                    }});
                    Object.defineProperty(win.HTMLCanvasElement.prototype, 'toDataURL', {{
                        configurable: true,
                        writable: true,
                        value: function() {{
                            try {{
                                const c = cloneNoised(this);
                                if (c) return origToDataURL.apply(c, arguments);
                            }} catch (_) {{}}
                            return origToDataURL.apply(this, arguments);
                        }}
                    }});
                    if (typeof origToBlob === 'function') {{
                        Object.defineProperty(win.HTMLCanvasElement.prototype, 'toBlob', {{
                            configurable: true,
                            writable: true,
                            value: function() {{
                                try {{
                                    const c = cloneNoised(this);
                                    if (c) return origToBlob.apply(c, arguments);
                                }} catch (_) {{}}
                                return origToBlob.apply(this, arguments);
                            }}
                        }});
                    }}
                }}
            }} catch (_) {{}}

            // 5c. Inaudible AudioContext Fingerprint Noise
            try {{
                if (win.AudioBuffer && win.AudioBuffer.prototype.getChannelData) {{
                    const origGCD = win.AudioBuffer.prototype.getChannelData;
                    Object.defineProperty(win.AudioBuffer.prototype, 'getChannelData', {{
                        configurable: true,
                        writable: true,
                        value: function() {{
                            const data = origGCD.apply(this, arguments);
                            try {{
                                if (data && data.length > 32 && !data.__doomNoised) {{
                                    let s = __doomDocSeed;
                                    const step = Math.max(1, data.length >> 4);
                                    for (let i = 0; i < data.length; i += step) {{
                                        s = (Math.imul(s ^ (s >>> 15), 2246822507) ^ (s >>> 13)) >>> 0;
                                        data[i] += ((s & 1) ? 1 : -1) * 1e-7;
                                    }}
                                    try {{ Object.defineProperty(data, '__doomNoised', {{ value: true }}); }} catch (_) {{}}
                                }}
                            }} catch (_) {{}}
                            return data;
                        }}
                    }});
                }}
            }} catch (_) {{}}

            // 5d. WebGL Unmasked GPU / Renderer Masking
            try {{
                const maskWebGL = (proto) => {{
                    if (!proto || !proto.getParameter) return;
                    const origGetParam = proto.getParameter;
                    Object.defineProperty(proto, 'getParameter', {{
                        configurable: true,
                        writable: true,
                        value: function(pname) {{
                            if (pname === 0x9245) return 'Google Inc.';
                            if (pname === 0x9246) return 'ANGLE (Generic GPU)';
                            return origGetParam.apply(this, arguments);
                        }}
                    }});
                }};
                if (win.WebGLRenderingContext) maskWebGL(win.WebGLRenderingContext.prototype);
                if (win.WebGL2RenderingContext) maskWebGL(win.WebGL2RenderingContext.prototype);
            }} catch (_) {{}}

            // 5e. Normalize High-Entropy Device / OS / Connection / Battery / Voice / Font Surfaces
            try {{
                const nav = win.navigator;
                if (nav) {{
                    const safeDef = (obj, prop, getter) => {{
                        try {{
                            Object.defineProperty(obj, prop, {{ configurable: true, get: getter }});
                        }} catch (_) {{}}
                    }};
                    if ('deviceMemory' in nav) safeDef(nav, 'deviceMemory', () => 8);
                    if ('hardwareConcurrency' in nav) safeDef(nav, 'hardwareConcurrency', () => 8);
                    if ('connection' in nav && nav.connection) {{
                        const fakeConn = {{
                            effectiveType: '4g',
                            type: 'unknown',
                            rtt: 100,
                            downlink: 10,
                            saveData: false,
                            onchange: null,
                            addEventListener() {{}},
                            removeEventListener() {{}},
                            dispatchEvent() {{ return true; }}
                        }};
                        safeDef(nav, 'connection', () => fakeConn);
                    }}
                    if (typeof nav.getBattery === 'function') {{
                        safeDef(nav, 'getBattery', () => () => Promise.resolve({{
                            charging: true,
                            chargingTime: 0,
                            dischargingTime: Infinity,
                            level: 1,
                            onchargingchange: null,
                            onchargingtimechange: null,
                            ondischargingtimechange: null,
                            onlevelchange: null,
                            addEventListener() {{}},
                            removeEventListener() {{}},
                            dispatchEvent() {{ return true; }}
                        }}));
                    }}
                }}
                if (win.screen) {{
                    try {{
                        Object.defineProperty(win.screen, 'availLeft', {{ configurable: true, get: () => 0 }});
                        Object.defineProperty(win.screen, 'availTop', {{ configurable: true, get: () => 0 }});
                    }} catch (_) {{}}
                }}
                if (typeof win.getScreenDetails === 'function') {{
                    win.getScreenDetails = () => Promise.reject(new DOMException('Blocked by Doom Device Guard', 'NotAllowedError'));
                }}
                if (typeof win.queryLocalFonts === 'function') {{
                    win.queryLocalFonts = () => Promise.reject(new DOMException('Blocked by Doom Device Guard', 'NotAllowedError'));
                }}
                if (win.speechSynthesis && typeof win.speechSynthesis.getVoices === 'function') {{
                    win.speechSynthesis.getVoices = () => [];
                }}
            }} catch (_) {{}}
        }}

        // 6. Strict Anti-IP (IPv4/IPv6/mDNS) WebRTC Sanitizer & Connected-Peripheral Lockdown
        if (STRICT_ANTI_IP) {{
            try {{
                const IP_V4_RE = /\b(?:\d{{1,3}}\.){{3}}\d{{1,3}}\b/;
                const IP_V6_RE = /\b(?:[0-9a-f]{{1,4}}:){{2,}}[0-9a-f:]*\b/i;
                const isSafeCandidate = (candStr) => {{
                    if (!candStr) return true;
                    // Reject host, srflx, prflx, and mDNS .local candidates (allow TURN relay only)
                    if (/\btyp\s+(host|srflx|prflx)\b/i.test(candStr)) return false;
                    if (/\.local\b/i.test(candStr)) return false;
                    if (!/\btyp\s+relay\b/i.test(candStr)) return false;
                    return true;
                }};
                const sanitizeSdpText = (sdp) => {{
                    if (typeof sdp !== 'string') return sdp;
                    return sdp
                        .split(/\r?\n/)
                        .filter(line => !/^a=candidate:/i.test(line) || isSafeCandidate(line))
                        .map(line => {{
                            if (/^c=IN\s+IP4\s+/i.test(line)) return 'c=IN IP4 0.0.0.0';
                            if (/^c=IN\s+IP6\s+/i.test(line)) return 'c=IN IP6 ::';
                            if (/^o=/i.test(line)) {{
                                return line.replace(/IN\s+IP4\s+\S+/i, 'IN IP4 0.0.0.0').replace(/IN\s+IP6\s+\S+/i, 'IN IP6 ::');
                            }}
                            if (/^a=rtcp:/i.test(line)) return 'a=rtcp:9 IN IP4 0.0.0.0';
                            return line;
                        }})
                        .join('\r\n');
                }};
                const sanitizeSdp = (desc) => {{
                    if (!desc || typeof desc.sdp !== 'string') return desc;
                    return {{ type: desc.type, sdp: sanitizeSdpText(desc.sdp) }};
                }};
                const sanitizeStatsReport = (report) => {{
                    if (!report || typeof report.forEach !== 'function') return report;
                    const cleanMap = new Map();
                    report.forEach((stat, id) => {{
                        if (!stat) return;
                        if (stat.type === 'local-candidate' || stat.type === 'remote-candidate') {{
                            if (stat.candidateType && stat.candidateType !== 'relay') return;
                        }}
                        const copy = Object.assign({{}}, stat);
                        for (const k of ['ip', 'address', 'relatedAddress']) {{
                            if (k in copy && typeof copy[k] === 'string' && (IP_V4_RE.test(copy[k]) || IP_V6_RE.test(copy[k]) || copy[k].endsWith('.local'))) {{
                                copy[k] = '0.0.0.0';
                            }}
                        }}
                        cleanMap.set(id, copy);
                    }});
                    return cleanMap;
                }};

                const OrigRTC = win.RTCPeerConnection || win.webkitRTCPeerConnection;
                if (OrigRTC) {{
                    const WrappedRTC = function(config, constraints) {{
                        const cfg = Object.assign({{}}, config || {{}});
                        cfg.iceTransportPolicy = 'relay';
                        const pc = new OrigRTC(cfg, constraints);
                        const origAddListener = pc.addEventListener.bind(pc);
                        pc.addEventListener = function(type, listener, opts) {{
                            if (type === 'icecandidate' && typeof listener === 'function') {{
                                return origAddListener(type, function(ev) {{
                                    if (ev && ev.candidate && !isSafeCandidate(ev.candidate.candidate)) return;
                                    return listener.call(this, ev);
                                }}, opts);
                            }}
                            return origAddListener(type, listener, opts);
                        }};
                        let userOnIce = null;
                        origAddListener('icecandidate', function(ev) {{
                            if (ev && ev.candidate && !isSafeCandidate(ev.candidate.candidate)) return;
                            if (typeof userOnIce === 'function') return userOnIce.call(this, ev);
                        }});
                        Object.defineProperty(pc, 'onicecandidate', {{
                            configurable: true,
                            get() {{ return userOnIce; }},
                            set(fn) {{ userOnIce = fn; }}
                        }});
                        for (const prop of ['localDescription', 'currentLocalDescription', 'pendingLocalDescription']) {{
                            const origDesc = Object.getOwnPropertyDescriptor(OrigRTC.prototype, prop);
                            if (origDesc && origDesc.get) {{
                                Object.defineProperty(pc, prop, {{
                                    configurable: true,
                                    get() {{ return sanitizeSdp(origDesc.get.call(this)); }}
                                }});
                            }}
                        }}
                        if (typeof pc.createOffer === 'function') {{
                            const origOffer = pc.createOffer.bind(pc);
                            pc.createOffer = async function() {{ return sanitizeSdp(await origOffer.apply(this, arguments)); }};
                        }}
                        if (typeof pc.createAnswer === 'function') {{
                            const origAnswer = pc.createAnswer.bind(pc);
                            pc.createAnswer = async function() {{ return sanitizeSdp(await origAnswer.apply(this, arguments)); }};
                        }}
                        if (typeof pc.addIceCandidate === 'function') {{
                            const origAddIce = pc.addIceCandidate.bind(pc);
                            pc.addIceCandidate = async function(cand) {{
                                if (cand && cand.candidate && !isSafeCandidate(cand.candidate)) return;
                                return origAddIce.apply(this, arguments);
                            }};
                        }}
                        if (typeof pc.getStats === 'function') {{
                            const origStats = pc.getStats.bind(pc);
                            pc.getStats = async function() {{ return sanitizeStatsReport(await origStats.apply(this, arguments)); }};
                        }}
                        return pc;
                    }};
                    WrappedRTC.prototype = OrigRTC.prototype;
                    try {{ Object.setPrototypeOf(WrappedRTC, OrigRTC); }} catch (_) {{}}
                    if (win.RTCPeerConnection) win.RTCPeerConnection = WrappedRTC;
                    if (win.webkitRTCPeerConnection) win.webkitRTCPeerConnection = WrappedRTC;
                }}

                // Lock down connected peripheral APIs (USB, HID, Serial, Bluetooth, NFC, MIDI, Gamepads, Keyboard Layout)
                const nav = win.navigator;
                if (nav) {{
                    for (const api of ['usb', 'hid', 'serial', 'bluetooth', 'nfc', 'presentation']) {{
                        if (api in nav) {{
                            try {{
                                Object.defineProperty(nav, api, {{
                                    configurable: false,
                                    get() {{
                                        return {{
                                            requestDevice: () => Promise.reject(new DOMException('Blocked by Doom Strict Device Guard', 'NotAllowedError')),
                                            requestPort: () => Promise.reject(new DOMException('Blocked by Doom Strict Device Guard', 'NotAllowedError')),
                                            scan: () => Promise.reject(new DOMException('Blocked by Doom Strict Device Guard', 'NotAllowedError')),
                                            getDevices: () => Promise.resolve([]),
                                            getPorts: () => Promise.resolve([]),
                                            addEventListener() {{}},
                                            removeEventListener() {{}}
                                        }};
                                    }}
                                }});
                            }} catch (_) {{}}
                        }}
                    }}
                    if (typeof nav.getGamepads === 'function') {{
                        try {{
                            Object.defineProperty(nav, 'getGamepads', {{ configurable: true, value: () => [] }});
                        }} catch (_) {{}}
                    }}
                    if (typeof nav.requestMIDIAccess === 'function') {{
                        try {{
                            Object.defineProperty(nav, 'requestMIDIAccess', {{
                                configurable: true,
                                value: () => Promise.reject(new DOMException('Blocked by Doom Strict Device Guard', 'NotAllowedError'))
                            }});
                        }} catch (_) {{}}
                    }}
                    if (nav.keyboard && typeof nav.keyboard.getLayoutMap === 'function') {{
                        try {{
                            Object.defineProperty(nav.keyboard, 'getLayoutMap', {{
                                configurable: true,
                                value: () => Promise.reject(new DOMException('Blocked by Doom Strict Device Guard', 'NotAllowedError'))
                            }});
                        }} catch (_) {{}}
                    }}
                    // Suppress peripheral hot-plug events (gamepad / USB mic attach-detach side channels)
                    try {{
                        const origWinAdd = win.addEventListener.bind(win);
                        win.addEventListener = function(type, fn, opts) {{
                            if (type === 'gamepadconnected' || type === 'gamepaddisconnected') return;
                            return origWinAdd(type, fn, opts);
                        }};
                    }} catch (_) {{}}

                    // Sanitize enumerateDevices() & block devicechange until getUserMedia() actually succeeds
                    if (nav.mediaDevices && nav.mediaDevices.enumerateDevices) {{
                        if (typeof nav.mediaDevices.getUserMedia === 'function') {{
                            const origGUM = nav.mediaDevices.getUserMedia.bind(nav.mediaDevices);
                            nav.mediaDevices.getUserMedia = async function() {{
                                const stream = await origGUM.apply(this, arguments);
                                __doomMediaGranted = true;
                                return stream;
                            }};
                        }}
                        const origEnum = nav.mediaDevices.enumerateDevices.bind(nav.mediaDevices);
                        nav.mediaDevices.enumerateDevices = async function() {{
                            const list = await origEnum();
                            return list.map(d => ({{
                                deviceId: __doomMediaGranted ? (d.deviceId || '') : '',
                                groupId: __doomMediaGranted ? (d.groupId || '') : '',
                                kind: d.kind,
                                label: __doomMediaGranted ? (d.label || '') : '',
                                toJSON() {{
                                    return {{
                                        deviceId: this.deviceId,
                                        groupId: this.groupId,
                                        kind: this.kind,
                                        label: this.label
                                    }};
                                }}
                            }}));
                        }};
                        if (typeof nav.mediaDevices.addEventListener === 'function') {{
                            const origMdAdd = nav.mediaDevices.addEventListener.bind(nav.mediaDevices);
                            nav.mediaDevices.addEventListener = function(type, fn, opts) {{
                                if (type === 'devicechange' && !__doomMediaGranted) return;
                                return origMdAdd(type, fn, opts);
                            }};
                        }}
                    }}
                }}
            }} catch (_) {{}}
        }}

        // Patch dynamically accessed same-origin / about:blank iframe windows to prevent prototype bypasses
        try {{
            if (win.HTMLIFrameElement && win.HTMLIFrameElement.prototype) {{
                const cwDesc = Object.getOwnPropertyDescriptor(win.HTMLIFrameElement.prototype, 'contentWindow');
                if (cwDesc && cwDesc.get) {{
                    Object.defineProperty(win.HTMLIFrameElement.prototype, 'contentWindow', {{
                        configurable: true,
                        get() {{
                            const cw = cwDesc.get.call(this);
                            if (cw) {{
                                try {{ patchWindowShields(cw); }} catch (_) {{}}
                            }}
                            return cw;
                        }}
                    }});
                }}
                const cdDesc = Object.getOwnPropertyDescriptor(win.HTMLIFrameElement.prototype, 'contentDocument');
                if (cdDesc && cdDesc.get) {{
                    Object.defineProperty(win.HTMLIFrameElement.prototype, 'contentDocument', {{
                        configurable: true,
                        get() {{
                            const cd = cdDesc.get.call(this);
                            if (cd && cd.defaultView) {{
                                try {{ patchWindowShields(cd.defaultView); }} catch (_) {{}}
                            }}
                            return cd;
                        }}
                    }});
                }}
            }}
        }} catch (_) {{}}
    }};

    patchWindowShields(window);

    // 7. Plaintext HTTP Credential & PII Leak Guard (preserves native window.fetch / form.submit prototypes & HTTPS SSO)
    if (PII_LEAK_GUARD) {{
        try {{
            const isSensitiveField = (el) => {{
                if (!el || el.disabled) return false;
                const val = (el.value || '').trim();
                if (!val && el.type !== 'file') return false;
                if (el.type === 'password') return true;
                if (el.type === 'file' && el.files && el.files.length > 0) return true;
                const meta = [el.name, el.id, el.autocomplete, el.placeholder, el.type]
                    .filter(Boolean)
                    .join(' ')
                    .toLowerCase();
                return /(password|passwd|email|e-mail|address|street|postal|zip|phone|mobile|ssn|passport|card|cvv|iban|full.?name|first.?name|last.?name)/.test(meta);
            }};

            const nativeConfirm = window.confirm.bind(window);
            const allowFormSubmit = (form) => {{
                if (!form || form.tagName !== 'FORM') return true;
                const actionRaw = form.getAttribute('action') || location.href;
                let targetUrl;
                try {{ targetUrl = new URL(actionRaw, location.href); }} catch (_) {{ return true; }}

                const targetHost = targetUrl.hostname.toLowerCase().replace(/\.+$/, '');
                const isLocal = targetHost === 'localhost' || targetHost === '127.0.0.1' || targetHost === '[::1]';
                if (targetUrl.protocol !== 'http:' || isLocal) return true;
                const fields = Array.from(form.querySelectorAll('input, textarea, select'));
                if (!fields.some(isSensitiveField)) return true;

                return nativeConfirm(
                    GUARD_PREFIX +
                    'DOOM DATA LEAK GUARD:\n\nThis form is about to transmit your password, personal info, or files over UNENCRYPTED HTTP to:\n' +
                    targetUrl.origin + '\n\nAnyone on the network can read this data. Send anyway?'
                );
            }};

            document.addEventListener('submit', function(ev) {{
                try {{
                    if (!allowFormSubmit(ev.target)) {{
                        ev.preventDefault();
                        ev.stopImmediatePropagation();
                    }}
                }} catch (_) {{}}
            }}, true);
        }} catch (_) {{}}
    }}
}})();
"#,
        anti_adblock = anti_adblock,
        cookie_banner_blocking = cookie_banner_blocking,
        fingerprint_protection = fingerprint_protection,
        youtube_hide_shorts = youtube_hide_shorts,
        zero_telemetry_cookies = zero_telemetry_cookies,
        strict_anti_ip_mode = strict_anti_ip_mode,
        pii_leak_guard = pii_leak_guard,
        pii_guard_token_json = pii_guard_token_json
    )
}
