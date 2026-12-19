use adblock::cosmetic_filter_cache::ProceduralOrActionFilter;
use adblock::lists::{FilterSet, ParseOptions, RuleTypes};
use adblock::request::Request;
use adblock::resources::{MimeType, PermissionMask, Resource, ResourceType};
use adblock::Engine;
use base64::{engine::Engine as _, prelude::BASE64_STANDARD};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};
use url::Url;

use super::url_guard::{
    is_auth_or_payment_host, is_auth_or_sso_flow_url, is_private_or_loopback_host,
    sanitize_proxy_url,
};

#[derive(Debug, Clone, Serialize)]
pub struct ShieldStats {
    pub total_blocked: u64,
    pub ads_blocked: u64,
    pub trackers_blocked: u64,
    pub cookies_blocked: u64,
    pub custom_rules_count: usize,
    pub total_rules_count: usize,
    pub tab_blocked: HashMap<String, u64>,
}

/// Network evaluation outcome for a Chromium CEF request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkAction {
    Allow {
        rewritten_url: Option<String>,
    },
    Redirect {
        mime: String,
        body: Vec<u8>,
        rewritten_url: Option<String>,
    },
    Cancel,
}

/// Combined per-URL cosmetic CSS, procedural actions, and scriptlet bundle.
#[derive(Debug, Clone, Default)]
pub struct PageCosmeticBundle {
    pub css: String,
    pub injected_script: String,
    pub procedural_json: Vec<String>,
    pub generichide: bool,
}

pub struct SentryAdblocker {
    engine: RwLock<Arc<Engine>>,
    pub total_blocked: AtomicU64,
    pub ads_blocked: AtomicU64,
    pub trackers_blocked: AtomicU64,
    pub cookies_blocked: AtomicU64,
    tab_counts: RwLock<HashMap<String, u64>>,
    custom_rules_count: RwLock<usize>,
    total_rules_count: RwLock<usize>,
}

const FILTER_LIST_SOURCES: &[(&str, &str)] = &[
    ("easylist.txt", "https://easylist.to/easylist/easylist.txt"),
    ("easyprivacy.txt", "https://easylist.to/easylist/easyprivacy.txt"),
    (
        "ublock_filters.txt",
        "https://ublockorigin.github.io/uAssets/filters/filters.txt",
    ),
    (
        "ublock_quick_fixes.txt",
        "https://ublockorigin.github.io/uAssets/filters/quick-fixes.txt",
    ),
    (
        "ublock_privacy.txt",
        "https://ublockorigin.github.io/uAssets/filters/privacy.txt",
    ),
    (
        "ublock_annoyances_cookies.txt",
        "https://ublockorigin.github.io/uAssets/filters/annoyances-cookies.txt",
    ),
    (
        "peter_lowe.txt",
        "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=0",
    ),
];

const BUILTIN_AD_TRACKER_RULES: &[&str] = &[
    // YouTube Video Ads & Telemetry Endpoints (preserving normal low-latency media chunks & playback tracking)
    "||youtube.com/pagead/*",
    "||youtube.com/ptracking*",
    "||youtube.com/api/stats/ads*",
    "||youtube.com/get_midroll_info*",
    "||youtube.com/youtubei/v1/player/ad_break*",
    "||youtube.com/pcs/activeview*",
    "||youtube.com/youtubei/v1/log_event*",
    "||youtube.com/api/stats/atr*",
    "||www.youtube.com/youtubei/v1/log_event*",
    "||www.youtube.com/api/stats/atr*",
    "||s.youtube.com/api/stats/ads*",
    "||www.youtube.com/pagead/*",
    "||www.youtube.com/api/stats/ads*",
    "||www.youtube.com/get_midroll_info*",
    "||www.youtube.com/youtubei/v1/player/ad_break*",
    "||googlevideo.com/ptracking*",
    "*/videoplayback?*&oad=*",
    "*/videoplayback?oad=*",
    "*/videoplayback?*&adformat=*",
    // Surrogate Redirects so anti-adblock onerror/API checks pass cleanly without site lockouts
    "||pagead2.googlesyndication.com/pagead/js/adsbygoogle.js$script,redirect=googlesyndication_adsbygoogle.js,important",
    "||googlesyndication.com/pagead/js/adsbygoogle.js$script,redirect=googlesyndication_adsbygoogle.js,important",
    "*/pagead/js/adsbygoogle.js$script,redirect=googlesyndication_adsbygoogle.js",
    "||securepubads.g.doubleclick.net/tag/js/gpt.js$script,redirect=googletagservices_gpt.js,important",
    "||www.googletagservices.com/tag/js/gpt.js$script,redirect=googletagservices_gpt.js,important",
    "||googletagservices.com/tag/js/gpt.js$script,redirect=googletagservices_gpt.js",
    "||imasdk.googleapis.com/js/sdkloader/ima3.js$script,redirect=google-ima.js,important",
    "||www.google-analytics.com/analytics.js$script,redirect=google-analytics_analytics.js",
    "||google-analytics.com/analytics.js$script,redirect=google-analytics_analytics.js",
    "||www.googletagmanager.com/gtag/js$script,redirect=googletagmanager_gtm.js",
    "||www.googletagmanager.com/gtm.js$script,redirect=googletagmanager_gtm.js",
    "||widgets.outbrain.com/outbrain.js$script,redirect=outbrain-widget.js",
    "||blockadblock.com^$script,redirect=nobab.js,important",
    "||fuckadblock.com^$script,redirect=nofab.js,important",
    "*/prebid.js$script,redirect=noop.js",
    "*/advertising.js$script,redirect=noop.js",
    "*/adframe.js$script,redirect=noop.js",
    // Major Ad Networks & Programmatic Exchanges
    "||googleads.g.doubleclick.net^",
    "||static.doubleclick.net^",
    "||pubads.g.doubleclick.net^",
    "||ad.doubleclick.net^",
    "||doubleclick.net^",
    "||googlesyndication.com^",
    "||pagead2.googlesyndication.com^",
    "||tpc.googlesyndication.com^",
    "||googleadservices.com^",
    "||adservice.google.com^",
    "||fundingchoicesmessages.google.com^",
    "||amazon-adsystem.com^",
    "||adnxs.com^",
    "||pubmatic.com^",
    "||rubiconproject.com^",
    "||openx.net^",
    "||criteo.com^",
    "||criteo.net^",
    "||taboola.com^",
    "||outbrain.com^",
    "||revcontent.com^",
    "||mgid.com^",
    "||adsrvr.org^",
    "||casalemedia.com^",
    "||indexww.com^",
    "||smartadserver.com^",
    "||mediavine.com^",
    "||adthrive.com^",
    "||raptive.com^",
    "||ezoic.net^",
    "||ezoic.com^",
    "||popads.net^",
    "||propellerads.com^",
    "||exoclick.com^",
    "||trafficjunky.net^",
    "||zedo.com^",
    "||bidswitch.net^",
    "||spotxchange.com^",
    "||teads.tv^",
    "||triplelift.com^",
    "||sharethrough.com^",
    "||33across.com^",
    "||yieldmo.com^",
    "||gumgum.com^",
    "||sovrn.com^",
    "||lijit.com^",
    "||media.net^",
    "||adcolony.com^",
    "||applovin.com^",
    "||unityads.unity3d.com^",
    // Analytics, Telemetry & Cross-Site Tracking Pixels
    "||google-analytics.com^",
    "||googletagmanager.com^",
    "||analytics.google.com^",
    "||connect.facebook.net^$third-party",
    "||pixel.facebook.com^",
    "||an.facebook.com^",
    "||ads-twitter.com^",
    "||analytics.twitter.com^",
    "||bat.bing.com^",
    "||clarity.ms^",
    "||hotjar.com^",
    "||hotjar.io^",
    "||mouseflow.com^",
    "||fullstory.com^",
    "||logrocket.com^",
    "||mixpanel.com^",
    "||amplitude.com^",
    "||segment.io^",
    "||segment.com^",
    "||heap.io^",
    "||heapanalytics.com^",
    "||scorecardresearch.com^",
    "||quantserve.com^",
    "||newrelic.com^$third-party",
    "||nr-data.net^",
    "||bugsnag.com^$third-party",
    "||branch.io^$third-party",
    "||app.link^$third-party",
    "||appsflyer.com^",
    "||adjust.com^",
    "||kochava.com^",
    "||singular.net^",
    "||demdex.net^",
    "||omtrdc.net^",
    "||krxd.net^",
    "||bluekai.com^",
    "||rlcdn.com^",
    "||tapad.com^",
    "||agkn.com^",
    "||crwdcntrl.net^",
    "||eyeota.net^",
    "||chartbeat.com^",
    "||parsely.com^",
    "||skimresources.com^",
    "||viglink.com^",
    "||mc.yandex.ru^",
    "||analytics.tiktok.com^",
    "||ads.tiktok.com^",
    "||ads.linkedin.com^",
    "||px.ads.linkedin.com^",
    "||snap.licdn.com^",
    "||ads.pinterest.com^",
    "||ct.pinterest.com^",
    "||sc-static.net^",
    "||tr.snapchat.com^",
    "||adform.net^",
    "||serving-sys.com^",
    "||flashtalking.com^",
    "||moatads.com^",
    "||doubleverify.com^",
    "||adsafeprotected.com^",
    "||imrworldwide.com^",
    // Error Trackers, OEM Device Telemetry & Publisher Ad/Analytics Hosts
    "||sentry.io^$third-party",
    "||sentry-cdn.com^",
    "||rollbar.com^$third-party",
    "||trackjs.com^",
    "||luckyorange.com^",
    "||luckyorange.net^",
    "||optimizely.com^$third-party",
    "||samsungcloudsolution.com^",
    "||samsungacr.com^",
    "||samsungads.com^",
    "||api.ad.xiaomi.com^",
    "||data.mistat.xiaomi.com^",
    "||tracking.miui.com^",
    "||metrics.icloud.com^",
    "||metrics.mzstatic.com^",
    "||iadsdk.apple.com^",
    "||advertising.apple.com^",
    "||ads.yahoo.com^",
    "||analytics.yahoo.com^",
    "||udc.yahoo.com^",
    "||gemini.yahoo.com^",
    "||hm.baidu.com^",
    "||pos.baidu.com^",
    "||stats.wp.com^",
    "||pixel.wp.com^",
    "||events.redditmedia.com^",
    "||alb.reddit.com^",
    "||adobedtm.com^",
    "||2o7.net^",
    "||freshmarketer.com^",
    "||clicky.com^",
    "||getclicky.com^",
    "||statcounter.com^",
    "||mouseflow.com^",
    "||yandex.ru^$third-party",
    "||yadro.ru^",
    // Anti-Adblock Detection & Adblock-Wall Scripts
    "||admiral.com^$script,redirect=noop.js",
    "||getadmiral.com^$script,redirect=noop.js",
    "||b2c.com^$third-party",
    "||errorception.com^",
    "||pagefair.com^",
    "||pagefair.net^",
    "||detectadblock.com^",
    "||antiblock.org^",
    // Path-based common tracking & ad patterns
    "*/gtag/js?*",
    "*/gtm.js?*",
    "*/analytics.js",
    "*/fbevents.js",
    "*/pixel.gif?",
    "*/collect?v=2&*",
    // Cosmetic Rules for YouTube, feeds, and ad slots (parent-collapsing where supported)
    "youtube.com##ytd-ad-slot-renderer",
    "youtube.com##ytd-in-feed-ad-layout-renderer",
    "youtube.com##ytd-banner-promo-renderer",
    "youtube.com##ytd-statement-banner-renderer",
    "youtube.com##ytd-promoted-sparkles-web-renderer",
    "youtube.com##ytd-promoted-sparkles-text-search-renderer",
    "youtube.com##ytd-search-pyv-renderer",
    "youtube.com##ytd-display-ad-renderer",
    "youtube.com##ytd-companion-slot-renderer",
    "youtube.com##ytd-action-companion-ad-renderer",
    "youtube.com##ytd-player-legacy-desktop-watch-ads-renderer",
    "youtube.com###masthead-ad",
    "youtube.com###player-ads",
    "youtube.com##.ytp-ad-overlay-container",
    "youtube.com##.ytp-ad-image-overlay",
    "youtube.com##ytd-rich-item-renderer:has(ytd-ad-slot-renderer)",
    "youtube.com##ytd-rich-section-renderer:has(ytd-ad-slot-renderer)",
    "youtube.com##ytd-rich-section-renderer:has(ytd-statement-banner-renderer)",
    "m.youtube.com##ytm-promoted-sparkles-web-renderer",
    "m.youtube.com##ad-slot-renderer",
    "##ins.adsbygoogle[data-ad-status=\"unfilled\"]",
    "##ins.adsbygoogle",
    "##.google-auto-placed",
    "##[id^=\"div-gpt-ad\"]",
    "##[id^=\"google_ads_iframe\"]",
    "##.trc_rbox_container",
    "##.OUTBRAIN",
    // Exceptions so legitimate logins, checkouts, and media stay 100% intact
    "@@||accounts.google.com^",
    "@@||apis.google.com/js/api.js",
    "@@||login.microsoftonline.com^",
    "@@||login.live.com^",
    "@@||appleid.apple.com^",
    "@@||github.com^",
    "@@||js.stripe.com^",
    "@@||checkout.stripe.com^",
    "@@||www.paypal.com^",
    "@@||checkout.razorpay.com^",
    "@@||challenges.cloudflare.com^",
    "@@||www.recaptcha.net^",
    "@@||www.google.com/recaptcha/^",
    "@@||hcaptcha.com^",
    "@@||newassets.hcaptcha.com^",
    "@@||arkoselabs.com^",
    "@@||client-api.arkoselabs.com^",
    "@@||funcaptcha.com^",
    "@@||appleid.cdn-apple.com^",
    "@@||x.com/i/api/*",
    "@@||twitter.com/i/api/*",
    "@@||x.com/i/flow/*",
    "@@||twitter.com/i/flow/*",
    "@@||api.x.com^",
    "@@||api.twitter.com^",
    "@@||abs.twimg.com^",
    "@@||pbs.twimg.com^",
    "@@||ton.twimg.com^",
];

const BUILTIN_COOKIE_CMP_RULES: &[&str] = &[
    "||cdn.cookielaw.org^",
    "||onetrust.com^$third-party",
    "||optanon.blob.core.windows.net^",
    "||consent.cookiebot.com^",
    "||consentcdn.cookiebot.com^",
    "||consent.trustarc.com^",
    "||sdk.privacy-center.org^",
    "||api.privacy-center.org^",
    "||app.usercentrics.eu^",
    "||aggregator.service.usercentrics.eu^",
    "||cdn.consentmanager.net^",
    "||delivery.consentmanager.net^",
    "||quantcast.mgr.consensu.org^",
    "||cmp.quantcast.com^",
    "||cdn.iubenda.com^",
    "||hits-i.iubenda.com^",
    "||cookie-script.com^",
    "||cookieyes.com^",
    "||cdn-cookieyes.com^",
    "||osano.com^",
    "||cmp.osano.com^",
    "||sourcepoint.com^$third-party",
    "||sp-prod.net^",
];

const TRANSPARENT_1X1_GIF: &[u8] = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;";

const EMPTY_FRAME_HTML: &str = "<!DOCTYPE html><html><head><style>html,body{display:none!important;margin:0;padding:0;height:0;overflow:hidden;}</style></head><body></body></html>";

const GPT_SURROGATE_JS: &str = r#"(function(){
  'use strict';
  const noop = ()=>{};
  const listeners = new Map();
  const addEv = (ev, fn)=>{ if(!listeners.has(ev)) listeners.set(ev,[]); listeners.get(ev).push(fn); };
  const slots = [];
  const makeSlot = (adUnitPath, size, divId)=>{
    const s = {
      _div: divId || '',
      addService: ()=>s, setTargeting: ()=>s, clearTargeting: ()=>s, setCategoryExclusion: ()=>s,
      setCollapseEmptyDiv: ()=>s, setForceSafeFrame: ()=>s, setClickUrl: ()=>s, setCookieOptions: ()=>s,
      defineSizeMapping: ()=>s, updateTargetingFromMap: ()=>s,
      getAdUnitPath: ()=>String(adUnitPath||''), getSlotElementId: ()=>String(divId||''),
      getSizes: ()=>Array.isArray(size)?size:[], getTargeting: ()=>[], getTargetingKeys: ()=>[],
      getResponseInformation: ()=>null, getEscapedQemQueryId: ()=>''
    };
    slots.push(s);
    return s;
  };
  const pubadsObj = {
    enableSingleRequest: noop, enableAsyncRendering: noop, enableSyncRendering: noop,
    collapseEmptyDivs: noop, disableInitialLoad: noop, enableLazyLoad: noop,
    enableVideoAds: noop, setTargeting: ()=>pubadsObj, clearTargeting: ()=>pubadsObj,
    setCentering: noop, setCookieOptions: noop, setPrivacySettings: noop, setRequestNonPersonalizedAds: noop,
    setLocation: noop, setPublisherProvidedId: noop, setSafeFrameConfig: noop,
    getSlots: ()=>slots.slice(), getTargeting: ()=>[], getTargetingKeys: ()=>[],
    addEventListener: addEv, removeEventListener: noop,
    refresh: (list)=>{ (list||slots).forEach(sl=>{ const fns = listeners.get('slotRenderEnded')||[]; fns.forEach(fn=>{ try{ fn({slot:sl,isEmpty:true,size:null}); }catch(_){} }); }); },
    clear: noop
  };
  const gt = window.googletag || {};
  const queue = Array.isArray(gt.cmd) ? gt.cmd : [];
  gt.apiReady = true;
  gt.pubadsReady = true;
  gt.cmd = { push: (fn)=>{ if(typeof fn==='function'){ try{ fn(); }catch(_){} } return 0; } };
  gt.pubads = ()=>pubadsObj;
  gt.companionAds = ()=>({ setRefreshUnfilledSlots: noop });
  gt.content = ()=>({ setContent: noop });
  gt.sizeMapping = ()=>({ addSize: function(){return this;}, build: ()=>[] });
  gt.defineSlot = makeSlot;
  gt.defineOutOfPageSlot = makeSlot;
  gt.destroySlots = noop;
  gt.enableServices = noop;
  gt.display = (id)=>{
    const s = slots.find(x=>x.getSlotElementId()===id) || makeSlot('',[],id);
    const fns = listeners.get('slotRenderEnded')||[];
    fns.forEach(fn=>{ try{ fn({slot:s,isEmpty:true,size:null}); }catch(_){} });
  };
  window.googletag = gt;
  queue.forEach(fn=>{ if(typeof fn==='function'){ try{ fn(); }catch(_){} } });
})();"#;

const IMA_SURROGATE_JS: &str = r#"(function(){
  'use strict';
  const noop = ()=>{};
  window.google = window.google || {};
  const EvType = {
    ADS_MANAGER_LOADED: 'adsManagerLoaded',
    ALL_ADS_COMPLETED: 'allAdsCompleted',
    CONTENT_PAUSE_REQUESTED: 'contentPauseRequested',
    CONTENT_RESUME_REQUESTED: 'contentResumeRequested',
    COMPLETE: 'complete',
    SKIPPED: 'skipped',
    STARTED: 'started',
    AD_ERROR: 'adError'
  };
  class AdsManager {
    constructor(){ this._ev = new Map(); }
    addEventListener(t, fn){ if(!this._ev.has(t)) this._ev.set(t,[]); this._ev.get(t).push(fn); }
    removeEventListener(){}
    init(){}
    start(){
      const fire = (t)=>{ (this._ev.get(t)||[]).forEach(fn=>{ try{ fn({ type: t, getAd: ()=>({ isLinear: ()=>true, getSkipTimeOffset: ()=>0 }) }); }catch(_){} }); };
      setTimeout(()=>{ fire(EvType.CONTENT_RESUME_REQUESTED); fire(EvType.ALL_ADS_COMPLETED); }, 0);
    }
    pause(){} resume(){} stop(){} resize(){} destroy(){} setVolume(){} getRemainingTime(){ return 0; }
  }
  class AdsLoader {
    constructor(){ this._ev = new Map(); }
    addEventListener(t, fn){ if(!this._ev.has(t)) this._ev.set(t,[]); this._ev.get(t).push(fn); }
    removeEventListener(){}
    getSettings(){ return { setVpaidMode: noop, setLocale: noop, setPlayerType: noop, setPlayerVersion: noop }; }
    contentComplete(){}
    destroy(){}
    requestAds(){
      setTimeout(()=>{
        const fns = this._ev.get(EvType.ADS_MANAGER_LOADED)||[];
        const ev = { type: EvType.ADS_MANAGER_LOADED, getAdsManager: ()=>new AdsManager() };
        fns.forEach(fn=>{ try{ fn(ev); }catch(_){} });
      }, 0);
    }
  }
  window.google.ima = {
    AdDisplayContainer: function(){ return { initialize: noop, destroy: noop }; },
    AdsLoader,
    AdsManager,
    AdsRequest: function(){},
    AdsRenderingSettings: function(){},
    AdEvent: { Type: EvType },
    AdErrorEvent: { Type: { AD_ERROR: 'adError' } },
    AdsManagerLoadedEvent: { Type: { ADS_MANAGER_LOADED: EvType.ADS_MANAGER_LOADED } },
    ImaSdkSettings: { VpaidMode: { INSECURE: 2, ENABLED: 1, DISABLED: 0 } },
    settings: { setVpaidMode: noop, setLocale: noop }
  };
})();"#;

const ANALYTICS_SURROGATE_JS: &str = r#"(function(){
  'use strict';
  const noop = ()=>{};
  const ga = function(){
    const args = Array.from(arguments);
    for (const a of args) {
      if (a && typeof a === 'object' && typeof a.hitCallback === 'function') {
        try { setTimeout(a.hitCallback, 0); } catch(_) {}
      }
    }
  };
  ga.l = Date.now();
  ga.q = [];
  ga.create = noop;
  ga.getByName = ()=>null;
  ga.getAll = ()=>[];
  window[window.GoogleAnalyticsObject || 'ga'] = ga;
  if (!window.gtag) {
    window.gtag = function(){
      for (const a of arguments) {
        if (a && typeof a === 'object' && typeof a.event_callback === 'function') {
          try { setTimeout(a.event_callback, 0); } catch(_) {}
        }
      }
    };
  }
  window.dataLayer = window.dataLayer || [];
  if (Array.isArray(window.dataLayer)) {
    const origPush = window.dataLayer.push.bind(window.dataLayer);
    window.dataLayer.push = function(){
      for (const item of arguments) {
        if (item && typeof item === 'object' && typeof item.eventCallback === 'function') {
          try { setTimeout(item.eventCallback, 0); } catch(_) {}
        }
      }
      return origPush.apply(this, arguments);
    };
  }
})();"#;

const ADSBYGOOGLE_SURROGATE_JS: &str = r#"(function(){
  'use strict';
  const q = Array.isArray(window.adsbygoogle) ? window.adsbygoogle : [];
  const api = q.slice();
  api.loaded = true;
  api.push = function(cfg){
    try { if (cfg && typeof cfg.callback === 'function') setTimeout(cfg.callback, 0); } catch(_) {}
    return api.length;
  };
  window.adsbygoogle = api;
})();"#;

const NOBAB_SURROGATE_JS: &str = r#"(function(){
  'use strict';
  const makeStub = ()=>{
    const api = {
      _notDetected: [],
      onDetected: ()=>api,
      onNotDetected: (fn)=>{ if(typeof fn==='function') setTimeout(()=>fn(false), 1); return api; },
      on: (detect, fn)=>{ if(!detect && typeof fn==='function') setTimeout(fn, 1); return api; },
      setOption: ()=>api,
      check: ()=>{ api._notDetected.forEach(fn=>{ try{fn();}catch(_){} }); return false; },
      emitEvent: ()=>api,
      clearEvent: ()=>api
    };
    return api;
  };
  const bab = makeStub();
  window.blockAdBlock = bab;
  window.fuckAdBlock = bab;
  window.sniffAdBlock = bab;
  window.BlockAdBlock = function(){ return bab; };
  window.FuckAdBlock = function(){ return bab; };
})();"#;

const OUTBRAIN_SURROGATE_JS: &str = r#"(function(){
  'use strict';
  window.OBR = window.OBR || {
    extern: { renderWidgets: ()=>{}, reloadWidget: ()=>{}, researchWidget: ()=>{}, video: {} }
  };
  window._taboola = window._taboola || [];
})();"#;

fn make_text_resource(name: &str, aliases: &[&str], mime: MimeType, body: &str) -> Resource {
    Resource {
        name: name.to_string(),
        aliases: aliases.iter().map(|s| s.to_string()).collect(),
        kind: ResourceType::Mime(mime),
        content: BASE64_STANDARD.encode(body.as_bytes()),
        dependencies: vec![],
        permission: PermissionMask::default(),
    }
}

fn make_binary_resource(name: &str, aliases: &[&str], mime: MimeType, bytes: &[u8]) -> Resource {
    Resource {
        name: name.to_string(),
        aliases: aliases.iter().map(|s| s.to_string()).collect(),
        kind: ResourceType::Mime(mime),
        content: BASE64_STANDARD.encode(bytes),
        dependencies: vec![],
        permission: PermissionMask::default(),
    }
}

fn make_template_resource(name: &str, aliases: &[&str], template: &str) -> Resource {
    Resource {
        name: name.to_string(),
        aliases: aliases.iter().map(|s| s.to_string()).collect(),
        kind: ResourceType::Template,
        content: BASE64_STANDARD.encode(template.as_bytes()),
        dependencies: vec![],
        permission: PermissionMask::default(),
    }
}

/// Built-in uBlock-compatible surrogate redirects and scriptlet templates
/// available immediately at startup with zero network dependency.
fn builtin_adblock_resources() -> Vec<Resource> {
    vec![
        make_text_resource("noop.js", &["noopjs", "empty"], MimeType::ApplicationJavascript, "(()=>{})();"),
        make_text_resource("noop.txt", &["nooptext"], MimeType::TextPlain, ""),
        make_text_resource("noop.html", &["noopframe"], MimeType::TextHtml, EMPTY_FRAME_HTML),
        make_text_resource("noop.json", &["noopjson"], MimeType::ApplicationJson, "{}"),
        make_text_resource("noop.css", &["noopcss"], MimeType::TextCss, ""),
        make_binary_resource(
            "1x1.gif",
            &["1x1-transparent.gif", "2x2.png", "3x2.png", "32x32.png"],
            MimeType::ImageGif,
            TRANSPARENT_1X1_GIF,
        ),
        make_text_resource(
            "googlesyndication_adsbygoogle.js",
            &["googlesyndication.com/adsbygoogle.js", "adsbygoogle.js"],
            MimeType::ApplicationJavascript,
            ADSBYGOOGLE_SURROGATE_JS,
        ),
        make_text_resource(
            "googletagservices_gpt.js",
            &["googletagservices.com/gpt.js", "gpt.js"],
            MimeType::ApplicationJavascript,
            GPT_SURROGATE_JS,
        ),
        make_text_resource(
            "google-ima.js",
            &["google-ima3.js", "ima3.js"],
            MimeType::ApplicationJavascript,
            IMA_SURROGATE_JS,
        ),
        make_text_resource(
            "google-analytics_analytics.js",
            &["analytics.js"],
            MimeType::ApplicationJavascript,
            ANALYTICS_SURROGATE_JS,
        ),
        make_text_resource(
            "googletagmanager_gtm.js",
            &["gtm.js", "gtag.js"],
            MimeType::ApplicationJavascript,
            ANALYTICS_SURROGATE_JS,
        ),
        make_text_resource(
            "nobab.js",
            &["nobab", "bab-defuser.js"],
            MimeType::ApplicationJavascript,
            NOBAB_SURROGATE_JS,
        ),
        make_text_resource(
            "nofab.js",
            &["nofab", "fuckadblock.js-3.2.0"],
            MimeType::ApplicationJavascript,
            NOBAB_SURROGATE_JS,
        ),
        make_text_resource(
            "outbrain-widget.js",
            &["outbrain.js"],
            MimeType::ApplicationJavascript,
            OUTBRAIN_SURROGATE_JS,
        ),
        // Core uBlock Origin +js(...) scriptlet templates
        make_template_resource(
            "set-constant.js",
            &["set.js", "set-constant"],
            r#"(function(){try{const p={{1}},v={{2}};let val=undefined;if(v==='true')val=true;else if(v==='false')val=false;else if(v==='null')val=null;else if(v==='emptyObj')val={};else if(v==='emptyArr')val=[];else if(v==='noopFunc')val=function(){};else if(v==='trueFunc')val=function(){return true;};else if(v==='falseFunc')val=function(){return false;};else if(/^-?\d+$/.test(v))val=Number(v);else val=v;const parts=p.split('.');let obj=window;for(let i=0;i<parts.length-1;i++){obj=obj[parts[i]]=obj[parts[i]]||{};}Object.defineProperty(obj,parts[parts.length-1],{configurable:true,get:()=>val,set:()=>{}});}catch(_){}})();"#,
        ),
        make_template_resource(
            "abort-on-property-read.js",
            &["aopr.js", "abort-on-property-read"],
            r#"(function(){try{const parts={{1}}.split('.');let obj=window;for(let i=0;i<parts.length-1;i++){if(!obj)return;obj=obj[parts[i]];}const k=parts[parts.length-1];const err=new ReferenceError('Aborted');Object.defineProperty(obj,k,{configurable:true,get:()=>{throw err;},set:()=>{}});}catch(_){}})();"#,
        ),
        make_template_resource(
            "abort-on-property-write.js",
            &["aopw.js", "abort-on-property-write"],
            r#"(function(){try{const parts={{1}}.split('.');let obj=window;for(let i=0;i<parts.length-1;i++){if(!obj)return;obj=obj[parts[i]];}const k=parts[parts.length-1];const err=new ReferenceError('Aborted');Object.defineProperty(obj,k,{configurable:true,get:()=>undefined,set:()=>{throw err;}});}catch(_){}})();"#,
        ),
        make_template_resource(
            "noeval.js",
            &["noeval"],
            r#"(function(){window.eval=function(){};})();"#,
        ),
        make_template_resource(
            "nowebrtc.js",
            &["nowebrtc"],
            r#"(function(){const no=()=>{throw new Error('Blocked');};window.RTCPeerConnection=no;window.webkitRTCPeerConnection=no;})();"#,
        ),
        make_template_resource(
            "remove-attr.js",
            &["ra.js", "remove-attr"],
            r#"(function(){try{const attrs={{1}}.split('|');const sel={{2}}||'*';const run=()=>document.querySelectorAll(sel).forEach(el=>attrs.forEach(a=>el.removeAttribute(a.trim())));run();document.addEventListener('DOMContentLoaded',run);}catch(_){}})();"#,
        ),
        make_template_resource(
            "remove-class.js",
            &["rc.js", "remove-class"],
            r#"(function(){try{const cls={{1}}.split('|');const sel={{2}}||'*';const run=()=>document.querySelectorAll(sel).forEach(el=>cls.forEach(c=>el.classList.remove(c.trim())));run();document.addEventListener('DOMContentLoaded',run);}catch(_){}})();"#,
        ),
        make_template_resource(
            "nostif.js",
            &["setTimeout-defuser.js", "nostif", "no-setTimeout-if.js"],
            r#"(function(){try{const needle={{1}};const re=needle?new RegExp(needle):null;const orig=window.setTimeout;window.setTimeout=function(fn,ms){try{const s=String(fn||'');if(!re||re.test(s))return 0;}catch(_){}return orig.apply(this,arguments);};}catch(_){}})();"#,
        ),
        make_template_resource(
            "nosif.js",
            &["setInterval-defuser.js", "no-setInterval-if.js"],
            r#"(function(){try{const needle={{1}};const re=needle?new RegExp(needle):null;const orig=window.setInterval;window.setInterval=function(fn,ms){try{const s=String(fn||'');if(!re||re.test(s))return 0;}catch(_){}return orig.apply(this,arguments);};}catch(_){}})();"#,
        ),
        make_template_resource(
            "addEventListener-defuser.js",
            &["aeld.js", "prevent-addEventListener.js"],
            r#"(function(){try{const ev={{1}},pat={{2}};const evRe=ev?new RegExp(ev):null;const fnRe=pat?new RegExp(pat):null;const orig=EventTarget.prototype.addEventListener;EventTarget.prototype.addEventListener=function(t,fn){try{if((!evRe||evRe.test(String(t)))&&(!fnRe||fnRe.test(String(fn||''))))return;}catch(_){}return orig.apply(this,arguments);};}catch(_){}})();"#,
        ),
        make_template_resource(
            "json-prune.js",
            &["json-prune"],
            r#"(function(){try{const paths={{1}}.split(/\s+/).filter(Boolean);const prune=(o)=>{if(!o||typeof o!=='object')return o;for(const p of paths){const ks=p.split('.');let cur=o;for(let i=0;i<ks.length-1&&cur;i++)cur=cur[ks[i]];if(cur&&typeof cur==='object'&&ks[ks.length-1] in cur)delete cur[ks[ks.length-1]];}return o;};const orig=JSON.parse;JSON.parse=function(){return prune(orig.apply(this,arguments));};}catch(_){}})();"#,
        ),
    ]
}

fn decode_data_uri(uri: &str) -> Option<(String, Vec<u8>)> {
    let rest = uri.strip_prefix("data:")?;
    let (meta, payload) = rest.split_once(',')?;
    let is_b64 = meta.contains(";base64");
    let mime = meta
        .split(';')
        .next()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("application/javascript")
        .to_string();
    let bytes = if is_b64 {
        BASE64_STANDARD.decode(payload.trim()).ok()?
    } else {
        payload.as_bytes().to_vec()
    };
    Some((mime, bytes))
}

#[derive(Debug, Clone, Copy)]
pub struct FilterCheck<'a> {
    pub tab_id: &'a str,
    pub request_url: &'a str,
    pub source_url: &'a str,
    pub resource_type: &'a str,
    pub method: &'a str,
    pub adblock_enabled: bool,
    pub cookie_blocking_enabled: bool,
}

impl SentryAdblocker {
    pub fn new_with_dirs(custom_filter_path: Option<&Path>, filters_dir: Option<&Path>) -> Self {
        let (engine, custom_count, total_count) = Self::build_engine(custom_filter_path, filters_dir);
        Self {
            engine: RwLock::new(Arc::new(engine)),
            total_blocked: AtomicU64::new(0),
            ads_blocked: AtomicU64::new(0),
            trackers_blocked: AtomicU64::new(0),
            cookies_blocked: AtomicU64::new(0),
            tab_counts: RwLock::new(HashMap::new()),
            custom_rules_count: RwLock::new(custom_count),
            total_rules_count: RwLock::new(total_count),
        }
    }

    fn build_engine(
        custom_filter_path: Option<&Path>,
        filters_dir: Option<&Path>,
    ) -> (Engine, usize, usize) {
        let mut total_count = BUILTIN_AD_TRACKER_RULES.len() + BUILTIN_COOKIE_CMP_RULES.len();
        let mut custom_lines: Vec<String> = Vec::new();
        if let Some(path) = custom_filter_path
            && let Ok(meta) = fs::metadata(path)
            && meta.len() <= 2 * 1024 * 1024
            && let Ok(raw) = fs::read_to_string(path)
        {
            custom_lines = raw
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty() && !l.starts_with('!') && l.len() <= 2048)
                .take(50_000)
                .map(str::to_string)
                .collect();
        }
        let custom_count = custom_lines.len();
        total_count += custom_count;

        let mut source_max_mtime: Option<SystemTime> = custom_filter_path
            .and_then(|p| fs::metadata(p).ok())
            .and_then(|m| m.modified().ok());

        if let Some(dir) = filters_dir {
            for (fname, _) in FILTER_LIST_SOURCES {
                let p = dir.join(fname);
                if let Ok(meta) = fs::metadata(&p)
                    && let Ok(mod_t) = meta.modified()
                {
                    source_max_mtime = Some(match source_max_mtime {
                        Some(cur) if cur >= mod_t => cur,
                        _ => mod_t,
                    });
                }
            }

            let cache_path = dir.join("doom_engine_v2.dat");
            let sha_path = dir.join("doom_engine_v2.sha256");
            if let Ok(cache_meta) = fs::metadata(&cache_path)
                && cache_meta.len() <= 128 * 1024 * 1024
                && let Ok(cache_mtime) = cache_meta.modified()
            {
                let fresh = source_max_mtime.is_none_or(|src_t| cache_mtime >= src_t);
                if fresh
                    && let Some((expected_hex, cached_count_opt)) =
                        fs::read_to_string(&sha_path).ok().map(|s| {
                            let mut parts = s.trim().splitn(2, ':');
                            let h = parts.next().unwrap_or("").trim().to_string();
                            let c = parts.next().and_then(|v| v.trim().parse::<usize>().ok());
                            (h, c)
                        })
                    && expected_hex.len() == 64
                    && let Ok(bytes) = fs::read(&cache_path)
                {
                    let actual_hex = hex_sha256(&bytes);
                    if expected_hex.eq_ignore_ascii_case(&actual_hex) {
                        let mut engine = Engine::default();
                        if engine.deserialize(&bytes).is_ok() {
                            drop(bytes);
                            if let Some(cached_total) = cached_count_opt {
                                total_count = cached_total;
                            } else {
                                for (fname, _) in FILTER_LIST_SOURCES {
                                    if let Ok(raw) = fs::read_to_string(dir.join(fname)) {
                                        total_count += raw
                                            .lines()
                                            .filter(|l| !l.is_empty() && !l.starts_with('!'))
                                            .count();
                                    }
                                }
                            }
                            engine.use_resources(builtin_adblock_resources());
                            return (engine, custom_count, total_count);
                        }
                    }
                }
            }
        }

        let mut filter_set = FilterSet::new(false);
        // RuleTypes::All enables full cosmetic element-hiding, procedural filters, +js() scriptlets, and network rules.
        let opts = ParseOptions {
            rule_types: RuleTypes::All,
            ..Default::default()
        };

        filter_set.add_filter_list(BUILTIN_AD_TRACKER_RULES.join("\n"), opts);
        filter_set.add_filter_list(BUILTIN_COOKIE_CMP_RULES.join("\n"), opts);

        if let Some(dir) = filters_dir {
            for (fname, _) in FILTER_LIST_SOURCES {
                let p = dir.join(fname);
                if let Ok(raw) = fs::read_to_string(&p) {
                    total_count += raw
                        .lines()
                        .filter(|l| !l.is_empty() && !l.starts_with('!'))
                        .count();
                    filter_set.add_filter_list(raw, opts);
                }
            }
        }

        if !custom_lines.is_empty() {
            filter_set.add_filter_list(custom_lines.join("\n"), opts);
        }

        let mut engine = Engine::new_with_filter_set(filter_set);
        if let Some(dir) = filters_dir {
            let cache_path = dir.join("doom_engine_v2.dat");
            let sha_path = dir.join("doom_engine_v2.sha256");
            let serialized = engine.serialize();
            let digest_hex = format!("{}:{total_count}", hex_sha256(&serialized));
            let tmp_dat = dir.join("doom_engine_v2.dat.tmp");
            let tmp_sha = dir.join("doom_engine_v2.sha256.tmp");
            if fs::write(&tmp_dat, &serialized).is_ok() && fs::write(&tmp_sha, &digest_hex).is_ok() {
                let _ = fs::rename(&tmp_dat, &cache_path);
                let _ = fs::rename(&tmp_sha, &sha_path);
            }
        }
        engine.use_resources(builtin_adblock_resources());
        (engine, custom_count, total_count)
    }

    pub fn builtin_rule_count(&self) -> usize {
        self.total_rules_count
            .read()
            .map(|c| *c)
            .unwrap_or_else(|_| BUILTIN_AD_TRACKER_RULES.len() + BUILTIN_COOKIE_CMP_RULES.len())
    }

    pub fn reload_all(&self, custom_filter_path: Option<&Path>, filters_dir: Option<&Path>) {
        let (engine, custom_count, total_count) = Self::build_engine(custom_filter_path, filters_dir);
        if let Ok(mut guard) = self.engine.write() {
            *guard = Arc::new(engine);
        }
        if let Ok(mut c) = self.custom_rules_count.write() {
            *c = custom_count;
        }
        if let Ok(mut t) = self.total_rules_count.write() {
            *t = total_count;
        }
    }

    /// Queries full EasyList/uBlock cosmetic CSS, procedural filters, scriptlets, and $generichide
    /// state for a given page URL while respecting auth/checkout exemptions.
    pub fn cosmetic_resources_for_url(&self, url: &str) -> PageCosmeticBundle {
        if url.starts_with("doom://") || url.starts_with("sentry://") || url.is_empty() {
            return PageCosmeticBundle::default();
        }
        if let Ok(parsed) = Url::parse(url)
            && let Some(host) = parsed.host_str()
            && (is_auth_or_payment_host(host) || is_auth_or_sso_flow_url(url))
        {
            return PageCosmeticBundle::default();
        }
        let Ok(guard) = self.engine.read() else {
            return PageCosmeticBundle::default();
        };
        let engine = Arc::clone(&*guard);
        drop(guard);

        let res = engine.url_cosmetic_resources(url);
        let mut css_rules: Vec<String> = Vec::new();
        let mut hide_list: Vec<String> = res.hide_selectors.into_iter().take(600).collect();

        let mut procedural_json = Vec::new();
        for raw_proc in res.procedural_actions {
            if let Ok(proc_filter) = serde_json::from_str::<ProceduralOrActionFilter>(&raw_proc)
                && let Some((sel, style)) = proc_filter.as_css()
            {
                css_rules.push(format!("{sel} {{ {style} }}"));
                continue;
            }
            procedural_json.push(raw_proc);
        }

        // Pull common generic ad-box selectors cleanly unless the page has a $generichide exception
        if !res.generichide {
            let common_classes: Vec<String> = [
                "adsbygoogle",
                "google-auto-placed",
                "trc_rbox_container",
                "OUTBRAIN",
                "ad-slot",
                "ad-wrapper",
                "ad-banner",
                "ad-container",
                "sponsored-post",
            ]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
            let common_ids: Vec<String> = ["masthead-ad", "player-ads", "taboola-below-article-thumbnails"]
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            for extra in engine.hidden_class_id_selectors(&common_classes, &common_ids, &res.exceptions) {
                if !hide_list.contains(&extra) {
                    hide_list.push(extra);
                }
            }
        }

        if !hide_list.is_empty() {
            css_rules.push(format!(
                "{} {{ display: none !important; visibility: hidden !important; height: 0 !important; min-height: 0 !important; max-height: 0 !important; margin: 0 !important; padding: 0 !important; overflow: hidden !important; }}",
                hide_list.join(", ")
            ));
        }

        PageCosmeticBundle {
            css: css_rules.join("\n"),
            injected_script: res.injected_script,
            procedural_json,
            generichide: res.generichide,
        }
    }

    pub fn evaluate_request_readonly(
        &self,
        request_url: &str,
        source_url: &str,
        resource_type: &str,
        method: &str,
        adblock_enabled: bool,
        cookie_blocking_enabled: bool,
    ) -> NetworkAction {
        if !adblock_enabled && !cookie_blocking_enabled {
            return NetworkAction::Allow { rewritten_url: None };
        }
        if resource_type == "document"
            || request_url.starts_with("doom://")
            || request_url.starts_with("https://doom.local/")
            || request_url.starts_with("sentry://")
            || request_url.starts_with("https://sentry.local/")
            || request_url.starts_with("about:")
            || request_url.starts_with("blob:")
            || request_url.starts_with("data:")
        {
            return NetworkAction::Allow { rewritten_url: None };
        }

        // Zero-allocation fast path first: clean YouTube media segments and static asset CDNs bypass heavy engine & URL scans
        if is_fast_pass_media_or_cdn(request_url) {
            return NetworkAction::Allow { rewritten_url: None };
        }

        if is_host_exempt(request_url)
            || is_host_exempt(source_url)
            || is_auth_or_sso_flow_url(request_url)
            || is_auth_or_sso_flow_url(source_url)
        {
            return NetworkAction::Allow { rewritten_url: None };
        }

        let is_cmp_request = is_cookie_cmp_url(request_url);
        if (is_cmp_request && !cookie_blocking_enabled) || (!is_cmp_request && !adblock_enabled) {
            return NetworkAction::Allow { rewritten_url: None };
        }

        if adblock_enabled && is_youtube_ad_request(request_url) {
            if let Some((mime, body)) = fallback_surrogate_for_url(request_url, resource_type) {
                return NetworkAction::Redirect {
                    mime,
                    body,
                    rewritten_url: None,
                };
            }
            return NetworkAction::Cancel;
        }

        let Ok(guard) = self.engine.read() else {
            return NetworkAction::Allow { rewritten_url: None };
        };
        let engine = Arc::clone(&*guard);
        drop(guard);

        let Ok(req) = Request::new(request_url, source_url, resource_type, method) else {
            return NetworkAction::Allow { rewritten_url: None };
        };
        let result = engine.check_network_request(&req);
        let rewritten = result.rewritten_url.clone();

        if let Some(ref data_uri) = result.redirect
            && let Some((mime, body)) = decode_data_uri(data_uri)
        {
            return NetworkAction::Redirect {
                mime,
                body,
                rewritten_url: rewritten,
            };
        }

        if result.should_block() {
            if let Some((mime, body)) = fallback_surrogate_for_url(request_url, resource_type) {
                return NetworkAction::Redirect {
                    mime,
                    body,
                    rewritten_url: rewritten,
                };
            }
            return NetworkAction::Cancel;
        }

        NetworkAction::Allow {
            rewritten_url: rewritten,
        }
    }

    pub fn evaluate_request(&self, chk: FilterCheck<'_>) -> NetworkAction {
        let action = self.evaluate_request_readonly(
            chk.request_url,
            chk.source_url,
            chk.resource_type,
            chk.method,
            chk.adblock_enabled,
            chk.cookie_blocking_enabled,
        );
        if matches!(action, NetworkAction::Cancel | NetworkAction::Redirect { .. }) {
            let is_cmp_request = is_cookie_cmp_url(chk.request_url);
            self.total_blocked.fetch_add(1, Ordering::Relaxed);
            if is_cmp_request {
                self.cookies_blocked.fetch_add(1, Ordering::Relaxed);
            } else if is_tracker_url(chk.request_url) {
                self.trackers_blocked.fetch_add(1, Ordering::Relaxed);
            } else {
                self.ads_blocked.fetch_add(1, Ordering::Relaxed);
            }

            if let Ok(mut map) = self.tab_counts.write() {
                *map.entry(chk.tab_id.to_string()).or_insert(0) += 1;
            }
        }
        action
    }

    pub fn should_block_request_with_method(
        &self,
        request_url: &str,
        source_url: &str,
        resource_type: &str,
        method: &str,
        adblock_enabled: bool,
        cookie_blocking_enabled: bool,
    ) -> bool {
        matches!(
            self.evaluate_request_readonly(
                request_url,
                source_url,
                resource_type,
                method,
                adblock_enabled,
                cookie_blocking_enabled,
            ),
            NetworkAction::Cancel | NetworkAction::Redirect { .. }
        )
    }

    pub fn should_block_request_readonly(
        &self,
        request_url: &str,
        source_url: &str,
        resource_type: &str,
        adblock_enabled: bool,
        cookie_blocking_enabled: bool,
    ) -> bool {
        self.should_block_request_with_method(
            request_url,
            source_url,
            resource_type,
            "GET",
            adblock_enabled,
            cookie_blocking_enabled,
        )
    }

    #[cfg(test)]
    pub fn should_block_request(&self, chk: FilterCheck<'_>) -> bool {
        matches!(
            self.evaluate_request(chk),
            NetworkAction::Cancel | NetworkAction::Redirect { .. }
        )
    }

    pub fn tab_blocked_count(&self, tab_id: &str) -> u64 {
        self.tab_counts
            .read()
            .ok()
            .and_then(|m| m.get(tab_id).copied())
            .unwrap_or(0)
    }

    pub fn reset_tab_count(&self, tab_id: &str) {
        if let Ok(mut m) = self.tab_counts.write() {
            m.insert(tab_id.to_string(), 0);
        }
    }

    pub fn stats(&self) -> ShieldStats {
        let tab_blocked = self
            .tab_counts
            .read()
            .map(|m| m.clone())
            .unwrap_or_default();
        let custom_rules_count = self.custom_rules_count.read().map(|c| *c).unwrap_or(0);
        let total_rules_count = self.builtin_rule_count();
        ShieldStats {
            total_blocked: self.total_blocked.load(Ordering::Relaxed),
            ads_blocked: self.ads_blocked.load(Ordering::Relaxed),
            trackers_blocked: self.trackers_blocked.load(Ordering::Relaxed),
            cookies_blocked: self.cookies_blocked.load(Ordering::Relaxed),
            custom_rules_count,
            total_rules_count,
            tab_blocked,
        }
    }

    pub fn record_cookie_blocked(&self, tab_id: &str) {
        self.total_blocked.fetch_add(1, Ordering::Relaxed);
        self.cookies_blocked.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = self.tab_counts.write() {
            *map.entry(tab_id.to_string()).or_insert(0) += 1;
        }
    }
}

/// Provides a benign `200 OK` surrogate ONLY for SDK/anti-adblock scripts where a missing global
/// breaks site functionality or trips adblock walls; all regular ads, pixels, analytics, and
/// frames cancel cleanly (`ERR_BLOCKED_BY_CLIENT`) so network blocking stays strict.
fn fallback_surrogate_for_url(request_url: &str, resource_type: &str) -> Option<(String, Vec<u8>)> {
    if resource_type == "script" {
        let body = if contains_ascii_ci(request_url, "adsbygoogle") {
            Some(ADSBYGOOGLE_SURROGATE_JS)
        } else if contains_ascii_ci(request_url, "gpt.js") || contains_ascii_ci(request_url, "pubads") {
            Some(GPT_SURROGATE_JS)
        } else if contains_ascii_ci(request_url, "ima3.js") {
            Some(IMA_SURROGATE_JS)
        } else if contains_ascii_ci(request_url, "analytics.js")
            || contains_ascii_ci(request_url, "gtag/js")
            || contains_ascii_ci(request_url, "gtm.js")
        {
            Some(ANALYTICS_SURROGATE_JS)
        } else if contains_ascii_ci(request_url, "blockadblock")
            || contains_ascii_ci(request_url, "fuckadblock")
            || contains_ascii_ci(request_url, "detectadblock")
            || contains_ascii_ci(request_url, "admiral")
        {
            Some(NOBAB_SURROGATE_JS)
        } else if contains_ascii_ci(request_url, "outbrain") || contains_ascii_ci(request_url, "taboola") {
            Some(OUTBRAIN_SURROGATE_JS)
        } else {
            None
        };
        if let Some(js) = body {
            return Some(("application/javascript".into(), js.as_bytes().to_vec()));
        }
    }
    None
}

fn is_host_exempt(url: &str) -> bool {
    if url.is_empty() {
        return false;
    }
    Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(is_auth_or_payment_host))
        .unwrap_or(false)
}

fn hex_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

/// Downloads/refreshes real EasyList, EasyPrivacy, uBlock Origin & Peter Lowe filter lists in background.
/// Returns `true` if any filter list was newly downloaded or updated.
pub async fn sync_official_filter_lists(filters_dir: PathBuf, proxy_url: &str) -> bool {
    if fs::create_dir_all(&filters_dir).is_err() {
        return false;
    }

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .https_only(true);
    let trimmed_proxy = proxy_url.trim();
    if !trimmed_proxy.is_empty() {
        let Some(clean_proxy) = sanitize_proxy_url(trimmed_proxy) else {
            return false;
        };
        let Ok(proxy) = reqwest::Proxy::all(&clean_proxy) else {
            return false;
        };
        builder = builder.proxy(proxy);
    }

    let Ok(client) = builder.build() else {
        return false;
    };

    let max_age = Duration::from_secs(24 * 3600);
    let tasks = FILTER_LIST_SOURCES.iter().map(|(fname, url)| {
        let dest = filters_dir.join(fname);
        let client = client.clone();
        let url = *url;
        async move {
            let needs_fetch = match fs::metadata(&dest) {
                Ok(meta) => meta
                    .modified()
                    .ok()
                    .and_then(|m| SystemTime::now().duration_since(m).ok())
                    .map(|age| age > max_age)
                    .unwrap_or(true),
                Err(_) => true,
            };
            if !needs_fetch {
                return false;
            }
            if let Ok(resp) = client.get(url).send().await
                && resp.status().is_success()
                && resp.url().scheme() == "https"
                && resp
                    .url()
                    .host_str()
                    .is_some_and(|h| !is_private_or_loopback_host(h))
                && let Ok(text) = resp.text().await
                && text.len() > 100
                && text.len() < 25 * 1024 * 1024
                && !text.trim_start().starts_with('<')
            {
                let tmp = dest.with_extension("txt.tmp");
                if fs::write(&tmp, text.as_bytes()).is_ok() && fs::rename(&tmp, &dest).is_ok() {
                    return true;
                }
            }
            false
        }
    });

    futures::future::join_all(tasks).await.into_iter().any(|u| u)
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    if needle.len() > haystack.len() {
        return false;
    }
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

/// Instant zero-allocation fast-pass for clean streaming video chunks & trusted static asset CDNs.
fn is_fast_pass_media_or_cdn(url: &str) -> bool {
    if contains_ascii_ci(url, "googlevideo.com/videoplayback") {
        // Block ONLY explicit ad video segments (&oad= or &adformat=) so normal low-latency ctier=L streams keep playing
        return !contains_ascii_ci(url, "&oad=")
            && !contains_ascii_ci(url, "?oad=")
            && !contains_ascii_ci(url, "&adformat=");
    }
    contains_ascii_ci(url, "//i.ytimg.com/")
        || contains_ascii_ci(url, "//yt3.ggpht.com/")
        || contains_ascii_ci(url, "//fonts.gstatic.com/")
        || contains_ascii_ci(url, "//fonts.googleapis.com/")
        || contains_ascii_ci(url, "//avatars.githubusercontent.com/")
        || contains_ascii_ci(url, "objects.githubusercontent.com/")
        || contains_ascii_ci(url, "upload.youtube.com/")
        || contains_ascii_ci(url, "www.googleapis.com/upload/")
        || contains_ascii_ci(url, "speed.cloudflare.com/__")
        || contains_ascii_ci(url, "ooklaserver.net")
        || contains_ascii_ci(url, "nflxvideo.net/")
}

fn is_youtube_ad_request(url: &str) -> bool {
    if contains_ascii_ci(url, "googlevideo.com/videoplayback")
        && (contains_ascii_ci(url, "&oad=")
            || contains_ascii_ci(url, "?oad=")
            || contains_ascii_ci(url, "&adformat="))
    {
        return true;
    }
    contains_ascii_ci(url, "youtube.com/")
        && (contains_ascii_ci(url, "/pagead/")
            || contains_ascii_ci(url, "/api/stats/ads")
            || contains_ascii_ci(url, "/ptracking")
            || contains_ascii_ci(url, "/get_midroll_info")
            || contains_ascii_ci(url, "/youtubei/v1/player/ad_break"))
}

fn is_cookie_cmp_url(url: &str) -> bool {
    contains_ascii_ci(url, "cookielaw")
        || contains_ascii_ci(url, "onetrust")
        || contains_ascii_ci(url, "cookiebot")
        || contains_ascii_ci(url, "trustarc")
        || contains_ascii_ci(url, "usercentrics")
        || contains_ascii_ci(url, "consentmanager")
        || contains_ascii_ci(url, "iubenda")
        || contains_ascii_ci(url, "cookieyes")
        || contains_ascii_ci(url, "osano")
        || contains_ascii_ci(url, "fundingchoices")
}

fn is_tracker_url(url: &str) -> bool {
    contains_ascii_ci(url, "analytics")
        || contains_ascii_ci(url, "clarity.ms")
        || contains_ascii_ci(url, "hotjar")
        || contains_ascii_ci(url, "mixpanel")
        || contains_ascii_ci(url, "amplitude")
        || contains_ascii_ci(url, "segment.")
        || contains_ascii_ci(url, "pixel")
        || contains_ascii_ci(url, "scorecardresearch")
        || contains_ascii_ci(url, "googletagmanager")
}

/// Identifies analytics/advertising tracking cookies blocked on the HTTP wire by the
/// Zero-Telemetry Cookie Firewall while preserving session, login, CSRF, preference,
/// and consent cookies (`OptanonConsent`, `CookieConsent`, `SOCS`, `euconsent-v2`) required for sites to work.
pub fn is_tracking_cookie_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    const PRESERVED: &[&str] = &[
        "optanonconsent",
        "cookieconsent",
        "euconsent-v2",
        "didomi_token",
        "socs",
        "consent",
    ];
    if PRESERVED.iter().any(|p| lower == *p) {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "_ga",
        "_gid",
        "_gat",
        "_gcl_",
        "_fbp",
        "_fbc",
        "_hj",
        "_clck",
        "_clsk",
        "_uetsid",
        "_uetvid",
        "_uetmsclkid",
        "_scid",
        "_tt_enable_cookie",
        "_ttp",
        "_pin_unauth",
        "_rdt_uuid",
        "mp_",
        "ajs_",
        "amplitude_id",
        "__utm",
        "__gads",
        "__gpi",
        "__eoi",
        "trc_cookie_storage",
        "permutive",
        "pbjs",
        "sharedid",
        "_cc_id",
        "_ym_uid",
        "_ym_d",
    ];
    PREFIXES.iter().any(|p| lower.starts_with(p))
        || matches!(lower.as_str(), "ide" | "test_cookie" | "fr" | "muid" | "cto_bundle")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_ads_trackers_youtube_and_cookies_while_preserving_auth() {
        let shield = SentryAdblocker::new_with_dirs(None, None);
        let action = shield.evaluate_request(FilterCheck {
            tab_id: "t1",
            request_url: "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
            source_url: "https://example.com/",
            resource_type: "script",
            method: "GET",
            adblock_enabled: true,
            cookie_blocking_enabled: true,
        });
        assert!(matches!(action, NetworkAction::Redirect { .. }));

        assert!(shield.should_block_request(FilterCheck {
            tab_id: "t1",
            request_url: "https://www.youtube.com/api/stats/ads?ns=yt",
            source_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            resource_type: "xmlhttprequest",
            method: "POST",
            adblock_enabled: true,
            cookie_blocking_enabled: true,
        }));
        assert!(shield.should_block_request(FilterCheck {
            tab_id: "t1",
            request_url: "https://rr3---sn-abc.googlevideo.com/videoplayback?expire=1&oad=1",
            source_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            resource_type: "media",
            method: "GET",
            adblock_enabled: true,
            cookie_blocking_enabled: true,
        }));
        assert!(!shield.should_block_request(FilterCheck {
            tab_id: "t1",
            request_url: "https://rr3---sn-abc.googlevideo.com/videoplayback?expire=1&ctier=L",
            source_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            resource_type: "media",
            method: "GET",
            adblock_enabled: true,
            cookie_blocking_enabled: true,
        }));
        assert!(shield.should_block_request(FilterCheck {
            tab_id: "t1",
            request_url: "https://cdn.cookielaw.org/scripttemplates/otSDKStub.js",
            source_url: "https://example.com/",
            resource_type: "script",
            method: "GET",
            adblock_enabled: true,
            cookie_blocking_enabled: true,
        }));
        assert!(!shield.should_block_request(FilterCheck {
            tab_id: "t1",
            request_url: "https://accounts.google.com/gsi/client",
            source_url: "https://github.com/login",
            resource_type: "script",
            method: "GET",
            adblock_enabled: true,
            cookie_blocking_enabled: true,
        }));
        assert!(!shield.should_block_request(FilterCheck {
            tab_id: "t1",
            request_url: "https://js.stripe.com/v3/",
            source_url: "https://shop.example.com/checkout",
            resource_type: "script",
            method: "GET",
            adblock_enabled: true,
            cookie_blocking_enabled: true,
        }));
        assert!(!shield.should_block_request(FilterCheck {
            tab_id: "t1",
            request_url: "https://x.com/i/api/1.1/jot/client_event.json",
            source_url: "https://x.com/i/flow/login",
            resource_type: "xmlhttprequest",
            method: "POST",
            adblock_enabled: true,
            cookie_blocking_enabled: true,
        }));
        assert!(!shield.should_block_request(FilterCheck {
            tab_id: "t1",
            request_url: "https://client-api.arkoselabs.com/fc/gt2/public_key/123",
            source_url: "https://x.com/",
            resource_type: "script",
            method: "GET",
            adblock_enabled: true,
            cookie_blocking_enabled: true,
        }));
        assert!(!shield.should_block_request(FilterCheck {
            tab_id: "t1",
            request_url: "https://sentry.io/api/1/envelope/",
            source_url: "https://app.example.com/login",
            resource_type: "xmlhttprequest",
            method: "POST",
            adblock_enabled: true,
            cookie_blocking_enabled: true,
        }));
        assert_eq!(shield.tab_blocked_count("t1"), 4);
    }

    #[test]
    fn loads_cosmetic_rules_and_surrogates_and_preserves_consent_cookies() {
        let shield = SentryAdblocker::new_with_dirs(None, None);
        let yt_cosmetic = shield.cosmetic_resources_for_url("https://www.youtube.com/watch?v=dQw4w9WgXcQ");
        assert!(yt_cosmetic.css.contains("ytd-ad-slot-renderer"));
        assert!(yt_cosmetic.css.contains("#masthead-ad"));

        let gpt = shield.evaluate_request_readonly(
            "https://securepubads.g.doubleclick.net/tag/js/gpt.js",
            "https://news.example.com/",
            "script",
            "GET",
            true,
            true,
        );
        match gpt {
            NetworkAction::Redirect { mime, body, .. } => {
                assert_eq!(mime, "application/javascript");
                let text = String::from_utf8_lossy(&body);
                assert!(text.contains("slotRenderEnded"));
            }
            other => panic!("Expected GPT surrogate Redirect, got {other:?}"),
        }

        assert!(is_tracking_cookie_name("_ga_XYZ"));
        assert!(is_tracking_cookie_name("__gads"));
        assert!(!is_tracking_cookie_name("OptanonConsent"));
        assert!(!is_tracking_cookie_name("SOCS"));

        // Verify Google search result links are never hidden in CSS by :remove-attr rules
        let mut fset = FilterSet::new(false);
        fset.add_filter_list(
            "www.google.*###main a[href][ping^=\"/url?\"]:remove-attr(ping)\nwww.google.*###main a[href][data-sb^=\"/url?\"]:remove-attr(data-sb)".to_string(),
            ParseOptions {
                rule_types: RuleTypes::All,
                ..Default::default()
            },
        );
        let eng = Engine::new_with_filter_set(fset);
        let res = eng.url_cosmetic_resources("https://www.google.com/search?q=ad+block+test");
        assert!(!res.hide_selectors.iter().any(|s| s.contains("a[href]")));
        assert!(res.procedural_actions.iter().any(|p| p.contains("remove-attr")));
    }
}
