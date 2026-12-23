#!/usr/bin/env node
'use strict';
// Deterministic Privacy Controls & Manifest Parity Engine (`engine/privacy-controls.js`).
//
// Closes the highest-leverage Gate 1 (`Policy-Matches-Code`) & Gate 3 (`Regulatory-Ready`)
// false-negatives using zero external dependencies + `lib/fs-safe.js`:
//   1. Apple `PrivacyInfo.xcprivacy` XML Plist Cross-Verifier:
//      Deterministically parses `PrivacyInfo.xcprivacy` (`NSPrivacyTracking`,
//      `NSPrivacyTrackingDomains`, `NSPrivacyCollectedDataTypes`,
//      `NSPrivacyAccessedAPITypes` + reason codes) and cross-checks against source calls
//      to Apple Required Reason APIs (`UserDefaults`, `FileTimestamp`, `SystemBootTime`,
//      `DiskSpace`, `ActiveKeyboards`) and bundled tracking SDKs — catching App Store
//      ITMS-91053 / Guideline 5.1.1 rejections before submission.
//   2. Consent-Before-Tracker Order & Cookie/GPC Auditor:
//      Distinguishes guarded consent blocks (`if (hasConsent)` / consent callbacks /
//      early-return guards / Consent Mode default-denied) from unconditional top-level
//      analytics/pixel initialization, checks cookie-setting calls on session/auth
//      cookies for missing `HttpOnly`/`Secure`/`SameSite`, and checks whether CCPA /
//      analytics surfaces honor Global Privacy Control (`navigator.globalPrivacyControl`
//      / `Sec-GPC`).
//   3. Numeric Policy-TTL vs. Code Retention Parity:
//      Extracts explicit retention windows stated in Privacy Policy / `DATA_SAFETY.md`
//      (e.g., `30 days`, `90 days`, `1 year`) and compares against code/schema TTL
//      constants (`retentionDays`, `expireAfterSeconds`, `ttlSeconds`, `MAX_AGE_DAYS`,
//      SQL/Terraform retention intervals), flagging contradictions where code retains
//      data longer than disclosed or sets no TTL despite a bounded retention claim.
//
// Security & context-budget invariants:
//   - Zero external npm dependencies (Node >=18 built-ins only), zero subprocesses,
//     zero outbound network I/O (enclave-safe by construction).
//   - Fail-closed filesystem safety via `lib/fs-safe.js` (`O_NOFOLLOW`, bounded reads,
//     atomic writes, symlink rejection on targets and ancestors).
//   - Default compact JSON output strictly capped at `<= 8192` UTF-8 bytes (`<= 8 KiB`);
//     full reports offloaded only to explicit `--out <path>` or `.local/redline-audit/`.
//   - All outputs scrubbed via `engine/datasets.js` (`scrubString`, `scrubValue`) and
//     carry `framing: "pre-flight-risk-readiness-not-legal-counsel"`.

const fs = require('node:fs');
const path = require('node:path');

const {
  isPlainObject,
  makeSafeError,
  assertNoSymlinkAncestors,
  assertRealOrMissingNoSymlink,
  readRegularFileSafe,
  atomicWriteFileSafe,
} = require('../lib/fs-safe');
const {
  REQUIRED_FRAMING,
  readLedger,
} = require('../hooks/ledger');
const {
  MAX_QUERY_OUTPUT_BYTES,
  scrubString,
  scrubValue,
} = require('./datasets');
const {
  capToonPayload,
  parseOutputFormatFlag,
} = require('./toon-format');

const MAX_OUTPUT_BYTES = MAX_QUERY_OUTPUT_BYTES; // 8192 UTF-8 bytes
const MAX_SCAN_FILES = 2500;
const MAX_SCAN_DIRS = 1200;
const MAX_SCAN_DEPTH = 12;
const MAX_FILE_BYTES = 512 * 1024; // 512 KiB
const MAX_POLICY_BYTES = 1024 * 1024; // 1 MiB
const MAX_PLIST_BYTES = 512 * 1024; // 512 KiB
const MAX_PLIST_DEPTH = 16;
const MAX_PLIST_TOKENS = 20000;

const CONTROL_CHAR_RE = /[\0\r\n]/;
const FORBIDDEN_KEYS = Object.freeze(new Set(['__proto__', 'constructor', 'prototype']));

const SEVERITY_RANK = Object.freeze({
  BLOCK: 3,
  FAIL: 2,
  WARN: 1,
  INFO: 0,
});

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  'coverage',
  'out',
  'vendor',
  '.ai-audit',
  '.maestro',
  '.venv',
  'venv',
  '__pycache__',
  'target',
  '.local',
  '.crew',
  '.sloptimize',
  '.propellerhead-graph',
  'rustygraphify-out',
  '.worktrees',
  'worktrees',
  'pods',
  'deriveddata',
  '.build',
]);

const TEST_DIR_NAMES = new Set([
  'test',
  'tests',
  '__tests__',
  'spec',
  'specs',
  '__mocks__',
  'fixtures',
  '__fixtures__',
  'e2e',
]);

const SOURCE_EXTENSIONS = new Set([
  '.js',
  '.cjs',
  '.mjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.py',
  '.go',
  '.rs',
  '.rb',
  '.swift',
  '.m',
  '.mm',
  '.h',
  '.c',
  '.cc',
  '.cpp',
  '.kt',
  '.java',
  '.php',
  '.html',
  '.htm',
  '.vue',
  '.svelte',
]);

const APPLE_NATIVE_EXTENSIONS = new Set(['.swift', '.m', '.mm', '.h', '.c', '.cc', '.cpp']);
const SCHEMA_CONFIG_EXTENSIONS = new Set(['.sql', '.prisma', '.yaml', '.yml', '.json', '.tf']);
const POLICY_DOC_NAME_RE =
  /^(?:privacy(?:[_-]?policy)?|terms(?:[_-]?of[_-]?service)?|data[_-]?safety|retention(?:[_-]?policy)?|cookie[_-]?policy)\.(?:md|txt|rst)$/i;

// ---------------------------------------------------------------------------
// Apple Required Reason API Catalog (App Store ITMS-91053 / TN3152)
// ---------------------------------------------------------------------------

const APPLE_REQUIRED_REASON_APIS = Object.freeze({
  NSPrivacyAccessedAPICategoryUserDefaults: Object.freeze({
    shortName: 'UserDefaults',
    category: 'NSPrivacyAccessedAPICategoryUserDefaults',
    validReasons: Object.freeze(['CA92.1', '1C8F.1', 'C56D.1', 'AC6B.1']),
    appleNativeOnly: false,
    patterns: Object.freeze([
      new RegExp('\\bUserDefaults\\s*(?:\\.standard|\\(\\s*suiteName\\s*:|\\(\\s*\\))', ''),
      new RegExp('\\bNSUserDefaults\\b', ''),
      new RegExp('\\bstandardUserDefaults\\b', ''),
      new RegExp('@AppStorage\\s*\\(', ''),
    ]),
  }),
  NSPrivacyAccessedAPICategoryFileTimestamp: Object.freeze({
    shortName: 'FileTimestamp',
    category: 'NSPrivacyAccessedAPICategoryFileTimestamp',
    validReasons: Object.freeze(['DDA9.1', 'C617.1', '3B52.1', '0A2A.1']),
    appleNativeOnly: true,
    patterns: Object.freeze([
      new RegExp('\\b(?:NSFileCreationDate|NSFileModificationDate|contentModificationDateKey|creationDateKey)\\b', ''),
      new RegExp('\\battributesOfItem\\s*(?:\\(\\s*atPath\\s*:|AtPath\\s*:)', ''),
      new RegExp('\\b(?:fstat|lstat|stat|getattrlist|getattrlistbulk)\\s*\\(', ''),
    ]),
  }),
  NSPrivacyAccessedAPICategorySystemBootTime: Object.freeze({
    shortName: 'SystemBootTime',
    category: 'NSPrivacyAccessedAPICategorySystemBootTime',
    validReasons: Object.freeze(['35F9.1', '8FFB.1', '3D61.1']),
    appleNativeOnly: true,
    patterns: Object.freeze([
      new RegExp('\\bProcessInfo\\.processInfo\\.systemUptime\\b', ''),
      new RegExp('\\bsystemUptime\\b', ''),
      new RegExp('\\b(?:mach_absolute_time|mach_continuous_time)\\s*\\(', ''),
      new RegExp('\\b(?:CLOCK_UPTIME_RAW|CLOCK_MONOTONIC_RAW|KERN_BOOTTIME)\\b', ''),
    ]),
  }),
  NSPrivacyAccessedAPICategoryDiskSpace: Object.freeze({
    shortName: 'DiskSpace',
    category: 'NSPrivacyAccessedAPICategoryDiskSpace',
    validReasons: Object.freeze(['E174.1', '85F4.1', '7D9E.1', 'B728.1']),
    appleNativeOnly: true,
    patterns: Object.freeze([
      new RegExp('\\b(?:volumeAvailableCapacityKey|volumeAvailableCapacityForImportantUsageKey|volumeAvailableCapacityForOpportunisticUsageKey|volumeTotalCapacityKey)\\b', ''),
      new RegExp('\\b(?:NSFileSystemFreeSize|NSFileSystemSize|systemFreeSize|systemSize)\\b', ''),
      new RegExp('\\b(?:statfs|statvfs|fstatfs|fstatvfs)\\s*\\(', ''),
    ]),
  }),
  NSPrivacyAccessedAPICategoryActiveKeyboards: Object.freeze({
    shortName: 'ActiveKeyboards',
    category: 'NSPrivacyAccessedAPICategoryActiveKeyboards',
    validReasons: Object.freeze(['3EC4.1', '54BD.1']),
    appleNativeOnly: true,
    patterns: Object.freeze([
      new RegExp('\\bUITextInputMode\\.activeInputModes\\b', ''),
      new RegExp('\\bactiveInputModes\\b', ''),
    ]),
  }),
});

// High-specificity Apple-only symbols that unambiguously indicate Apple API calls even in
// hybrid/cross-platform repos (e.g., React Native / Capacitor / Flutter iOS wrappers).
const CROSS_PLATFORM_APPLE_API_PATTERNS = Object.freeze({
  NSPrivacyAccessedAPICategoryFileTimestamp: Object.freeze([
    new RegExp('\\b(?:NSFileCreationDate|NSFileModificationDate|contentModificationDateKey|creationDateKey)\\b', ''),
  ]),
  NSPrivacyAccessedAPICategorySystemBootTime: Object.freeze([
    new RegExp('\\bProcessInfo\\.processInfo\\.systemUptime\\b', ''),
  ]),
  NSPrivacyAccessedAPICategoryDiskSpace: Object.freeze([
    new RegExp('\\b(?:volumeAvailableCapacityKey|volumeAvailableCapacityForImportantUsageKey|NSFileSystemFreeSize)\\b', ''),
  ]),
  NSPrivacyAccessedAPICategoryActiveKeyboards: Object.freeze([
    new RegExp('\\bUITextInputMode\\.activeInputModes\\b', ''),
  ]),
});

// Tracking / Ad Attribution SDKs that constitute cross-app/ad tracking under App Store 5.1.1/5.1.2
// (requiring NSPrivacyTracking = true + NSPrivacyTrackingDomains + ATT).
const APPLE_TRACKING_SDK_DETECTORS = Object.freeze([
  {
    id: 'apple-idfa',
    label: 'Apple IDFA advertising identifier',
    regex: new RegExp('\\b(?:ASIdentifierManager|advertisingIdentifier)\\b', ''),
  },
  {
    id: 'facebook-sdk',
    label: 'Meta / Facebook iOS SDK',
    regex: new RegExp('\\b(?:FBSDKCoreKit|FBAudienceNetwork|FBSDKLoginKit|react-native-fbsdk(?:-next)?|facebook-ios-sdk)\\b', 'i'),
  },
  {
    id: 'google-mobile-ads',
    label: 'Google Mobile Ads / AdMob SDK',
    regex: new RegExp('\\b(?:GoogleMobileAds|GADMobileAds|Google-Mobile-Ads-SDK|react-native-google-mobile-ads)\\b', 'i'),
  },
  {
    id: 'appsflyer',
    label: 'AppsFlyer Attribution SDK',
    regex: new RegExp('\\b(?:AppsFlyerLib|AppsFlyerFramework|react-native-appsflyer)\\b', 'i'),
  },
  {
    id: 'adjust',
    label: 'Adjust Attribution SDK',
    regex: new RegExp('\\b(?:AdjustSdk|ADJConfig|react-native-adjust)\\b|(?:^|\\s)(?:import|pod)\\s+[\'"]?Adjust[\'"]?(?:\\s|,|$)', ''),
  },
  {
    id: 'branch',
    label: 'Branch Attribution SDK',
    regex: new RegExp('\\b(?:BranchSDK|react-native-branch)\\b|(?:^|\\s)pod\\s+[\'"]Branch[\'"]', 'i'),
  },
  {
    id: 'applovin',
    label: 'AppLovin Ad SDK',
    regex: new RegExp('\\b(?:AppLovinSDK|ALSdk)\\b', ''),
  },
  {
    id: 'ironsource',
    label: 'ironSource Ad SDK',
    regex: new RegExp('\\b(?:IronSource|IronSourceSDK)\\b', ''),
  },
  {
    id: 'unity-ads',
    label: 'Unity Ads SDK',
    regex: new RegExp('\\b(?:UnityAds|UADSMetaData)\\b', ''),
  },
  {
    id: 'tiktok-sdk',
    label: 'TikTok Business SDK',
    regex: new RegExp('\\bTikTokBusinessSDK\\b', ''),
  },
  {
    id: 'meta-pixel',
    label: 'Meta Pixel (fbq)',
    regex: new RegExp('\\bfbq\\s*\\(\\s*[\'"](?:init|track|trackCustom)[\'"]', 'i'),
  },
]);

// Analytics / Crash Collection SDKs (require NSPrivacyCollectedDataTypes when bundled on Apple).
const APPLE_COLLECTION_SDK_DETECTORS = Object.freeze([
  {
    id: 'firebase-analytics',
    regex: new RegExp('\\b(?:FirebaseAnalytics|FirebaseCrashlytics|FIRAnalytics)\\b', ''),
  },
  {
    id: 'sentry-apple',
    regex: new RegExp('\\b(?:SentrySDK|@sentry/react-native)\\b|(?:^|\\s)(?:import|pod)\\s+[\'"]?Sentry[\'"]?(?:\\s|,|$)', ''),
  },
  {
    id: 'posthog-apple',
    regex: new RegExp('\\b(?:PostHogSDK|posthog-react-native|posthog-ios)\\b|\\bposthog\\s*\\.\\s*init\\s*\\(', 'i'),
  },
  {
    id: 'mixpanel-apple',
    regex: new RegExp('\\b(?:MixpanelInstance|mixpanel-react-native|mixpanel-swift)\\b|\\bmixpanel\\s*\\.\\s*init\\s*\\(', 'i'),
  },
  {
    id: 'amplitude-apple',
    regex: new RegExp('\\b(?:AmplitudeSwift|@amplitude/analytics-react-native)\\b|\\bamplitude\\s*\\.\\s*init\\s*\\(', 'i'),
  },
  {
    id: 'segment-apple',
    regex: new RegExp('\\b(?:@segment/analytics-react-native|analytics-swift)\\b', 'i'),
  },
]);

// ---------------------------------------------------------------------------
// Consent-Before-Tracker, Cookie & GPC Detectors
// (Constructed via `new RegExp` so this module never triggers `hooks/scanner.js` or itself.)
// ---------------------------------------------------------------------------

const TRACKER_INIT_DETECTORS = Object.freeze([
  {
    id: 'posthog',
    category: 'analytics',
    regex: new RegExp('\\bposthog\\s*\\.\\s*init\\s*\\(', 'i'),
    allowOptOutDefault: true,
  },
  {
    id: 'mixpanel',
    category: 'analytics',
    regex: new RegExp('\\bmixpanel\\s*\\.\\s*init\\s*\\(', 'i'),
    allowOptOutDefault: false,
  },
  {
    id: 'amplitude',
    category: 'analytics',
    regex: new RegExp('\\bamplitude\\s*\\.\\s*init\\s*\\(', 'i'),
    allowOptOutDefault: false,
  },
  {
    id: 'google-analytics',
    category: 'analytics',
    regex: new RegExp('\\bgtag\\s*\\(\\s*[\'"]config[\'"]', 'i'),
    allowGoogleConsentMode: true,
  },
  {
    id: 'meta-pixel',
    category: 'advertising-tracking',
    regex: new RegExp('\\bfbq\\s*\\(\\s*[\'"]init[\'"]', 'i'),
    allowOptOutDefault: false,
  },
  {
    id: 'segment',
    category: 'analytics',
    regex: new RegExp('\\banalytics\\s*\\.\\s*load\\s*\\(', 'i'),
    allowOptOutDefault: false,
  },
  {
    id: 'datadog-rum',
    category: 'observability-telemetry',
    regex: new RegExp('\\bdatadogRum\\s*\\.\\s*init\\s*\\(', 'i'),
    allowOptOutDefault: false,
  },
  {
    id: 'tiktok-pixel',
    category: 'advertising-tracking',
    regex: new RegExp('\\bttq\\s*\\.\\s*load\\s*\\(', 'i'),
    allowOptOutDefault: false,
  },
  {
    id: 'snap-pixel',
    category: 'advertising-tracking',
    regex: new RegExp('\\bsnaptr\\s*\\(\\s*[\'"]init[\'"]', 'i'),
    allowOptOutDefault: false,
  },
  {
    id: 'microsoft-clarity',
    category: 'analytics',
    regex: new RegExp('\\bclarity\\s*\\(\\s*[\'"]start[\'"]', 'i'),
    allowOptOutDefault: false,
  },
]);

const CONSENT_TOKEN_RE = new RegExp(
  '\\b(?:' +
    'has[_-]?consent|hasConsent|cookie[_-]?consent|cookieConsent|' +
    'consent[_-]?granted|consentGranted|tracking[_-]?consent|trackingConsent|' +
    'analytics[_-]?consent|analyticsConsent|marketing[_-]?consent|marketingConsent|' +
    'gdpr[_-]?consent|gdprConsent|user[_-]?consent|userConsent|' +
    'is[_-]?consent[_-]?given|isConsentGiven|consent[_-]?given|consentGiven|' +
    'consent[_-]?status|consentStatus|consent[_-]?accepted|consentAccepted|' +
    'opt[_-]?in|optIn|tracking[_-]?authorized|trackingAuthorized|' +
    'can[_-]?track|canTrack|allow[_-]?analytics|allowAnalytics|allow[_-]?tracking|allowTracking' +
  ')\\b|\\bconsent\\.(?:analytics|marketing|tracking|granted|accepted|optIn)\\b',
  'i'
);

const CONSENT_CALLBACK_RE = new RegExp(
  '\\b(?:' +
    'onConsent(?:Granted|Accepted|Ready|Change|Updated)?|' +
    'whenConsent(?:Granted|Ready)?|afterConsent|' +
    'requestTrackingAuthorization|__tcfapi|' +
    'OneTrust|Cookiebot|CookieYes|Didomi|Klaro|' +
    'consentManager\\s*\\.\\s*(?:on|subscribe|whenReady|addEventListener)' +
  ')\\b|addEventListener\\s*\\(\\s*[\'"][^\'"]*consent[^\'"]*[\'"]',
  'i'
);

const NEGATED_CONSENT_RE = new RegExp(
  '(?:!\\s*(?:[A-Za-z_$][\\w$.]*\\.)?(?:' +
    'hasConsent|has_consent|cookieConsent|cookie_consent|consentGranted|consent_granted|' +
    'trackingConsent|analyticsConsent|marketingConsent|gdprConsent|userConsent|' +
    'isConsentGiven|consentGiven|optIn|opt_in|canTrack|allowAnalytics|allowTracking|' +
    'consent\\.(?:analytics|marketing|tracking|granted|accepted)' +
  ')\\b|\\b(?:hasConsent|has_consent|cookieConsent|cookie_consent|consentGranted|consentStatus|consent)\\s*(?:===?|==)\\s*(?:false|[\'"](?:denied|rejected|false|none|opt_out)[\'"])|\\bnot\\s+(?:has_consent|cookie_consent|consent_granted|user_consent|opt_in)\\b)',
  'i'
);

const GOOGLE_CONSENT_DEFAULT_DENIED_RE = new RegExp(
  '\\bgtag\\s*\\(\\s*[\'"]consent[\'"]\\s*,\\s*[\'"]default[\'"][\\s\\S]{0,240}[\'"]denied[\'"]',
  'i'
);

const POSTHOG_OPT_OUT_DEFAULT_RE = new RegExp(
  'opt_out_capturing_by_default\\s*:\\s*true',
  'i'
);

const SESSION_COOKIE_NAME_RE = new RegExp(
  '(?:^|[_.-])(?:' +
    'sid|sess|session|sessionid|auth|auth[_-]?token|token|jwt|' +
    'access[_-]?token|refresh[_-]?token|id[_-]?token|' +
    'connect\\.sid|phpsessid|jsessionid|csrftoken|xsrf[_-]?token|' +
    'remember[_-]?me|__host-|__secure-|next-auth|authjs|supabase-auth|sb-[a-z0-9_-]*auth' +
  ')(?:$|[_.-])',
  'i'
);

const SET_COOKIE_HEADER_RE = new RegExp(
  '(?:setHeader|append|header|set)\\s*\\(\\s*[\'"]set-cookie[\'"]\\s*,',
  'i'
);

const RES_COOKIE_CALL_RE = new RegExp(
  '\\b(?:res|reply|response|ctx\\.cookies|cookies)\\s*\\.\\s*(?:cookie|set_cookie|set)\\s*\\(\\s*[\'"]([^\'"]{1,120})[\'"]',
  'i'
);

const DOCUMENT_COOKIE_ASSIGN_RE = new RegExp(
  '\\bdocument\\s*\\.\\s*cookie\\s*=\\s*([^;\\n]+)',
  'i'
);

const GPC_CLIENT_RE = new RegExp('\\bnavigator\\s*\\.\\s*globalPrivacyControl\\b', '');
const GPC_SERVER_RE = new RegExp('[\'"]sec-gpc[\'"]|\\bHTTP_SEC_GPC\\b|\\bSec-GPC\\b', 'i');
const GPC_GENERIC_RE = new RegExp('\\bglobalPrivacyControl\\b', '');

const CCPA_POLICY_RE = new RegExp(
  '\\b(?:ccpa|cpra|california\\s+consumer\\s+privacy|do\\s+not\\s+sell|do\\s+not\\s+share|global\\s+privacy\\s+control)\\b',
  'i'
);

// ---------------------------------------------------------------------------
// Retention / TTL Patterns
// ---------------------------------------------------------------------------

const WORD_NUMBERS = Object.freeze({
  one: 1,
  two: 2,
  three: 3,
  four: 4,
  five: 5,
  six: 6,
  seven: 7,
  eight: 8,
  nine: 9,
  ten: 10,
  fourteen: 14,
  fifteen: 15,
  thirty: 30,
  forty: 40,
  fortyfive: 45,
  sixty: 60,
  ninety: 90,
});

const POLICY_RETENTION_CONTEXT_RE =
  /\b(?:retain(?:ed|s|ing)?|retention|kept|keep(?:ing)?|stor(?:e|ed|es|age|ing)|persist(?:ed|s|ence)?|delet(?:e|ed|es|ion|ing)|purg(?:e|ed|es|ing)|expir(?:e|ed|es|ation|ing)|ttl|eras(?:e|ed|ure)|remov(?:e|ed|al)|archiv(?:e|ed|al)|auto[- ]?delete)\b/i;

const POLICY_NON_RETENTION_EXCLUSION_RE =
  /\b(?:free\s+trial|trial\s+period|refund|money[- ]?back|billing\s+cycle|advance\s+notice|prior\s+notice|written\s+notice|notice\s+of|respond\s+(?:to|within)|response\s+within|fulfill\s+your\s+request|verify\s+your\s+request|years?\s+old|years?\s+of\s+age|under\s+(?:the\s+age\s+of\s+)?(?:13|16|18)|at\s+least\s+(?:13|16|18)\s+years|effective\s+date|last\s+updated|copyright)\b/i;

const CODE_RETENTION_DAYS_RE = new RegExp(
  '(?:\\b(?:export\\s+)?(?:const|let|var)\\s+)?' +
  '\\b((?:[A-Za-z_][A-Za-z0-9_]{0,32})?(?:retention|retain|max[_-]?age|ttl|purge[_-]?after|expire[_-]?after|delete[_-]?after)[A-Za-z0-9_]{0,24}days|' +
  'retention[_-]?in[_-]?days|retention[_-]?days|max[_-]?age[_-]?days|ttl[_-]?days|purge[_-]?days|expire[_-]?days|delete[_-]?after[_-]?days)\\b' +
  '(?:\\s*:\\s*[A-Za-z0-9_<>|]+(?:\\s*[|&]\\s*[A-Za-z0-9_<>|]+)*)?\\s*[:=]\\s*([^,;)}\\]\\n#]+)',
  'i'
);

const CODE_RETENTION_SECONDS_RE = new RegExp(
  '(?:\\b(?:export\\s+)?(?:const|let|var)\\s+)?' +
  '\\b((?:[A-Za-z_][A-Za-z0-9_]{0,32})?(?:expire[_-]?after[_-]?seconds|ttl[_-]?seconds|retention[_-]?seconds|max[_-]?age[_-]?seconds|retention[_-]?ttl[_-]?sec(?:onds)?))\\b' +
  '(?:\\s*:\\s*[A-Za-z0-9_<>|]+(?:\\s*[|&]\\s*[A-Za-z0-9_<>|]+)*)?\\s*[:=]\\s*([^,;)}\\]\\n#]+)',
  'i'
);

const CODE_RETENTION_MS_RE = new RegExp(
  '(?:\\b(?:export\\s+)?(?:const|let|var)\\s+)?' +
  '\\b((?:[A-Za-z_][A-Za-z0-9_]{0,32})?(?:retention[_-]?ms|ttl[_-]?ms|max[_-]?age[_-]?ms|expire[_-]?after[_-]?ms))\\b' +
  '(?:\\s*:\\s*[A-Za-z0-9_<>|]+(?:\\s*[|&]\\s*[A-Za-z0-9_<>|]+)*)?\\s*[:=]\\s*([^,;)}\\]\\n#]+)',
  'i'
);

const CODE_RETENTION_OTHER_UNIT_RE = new RegExp(
  '(?:\\b(?:export\\s+)?(?:const|let|var)\\s+)?' +
  '\\b((?:[A-Za-z_][A-Za-z0-9_]{0,32})?(?:retention|max[_-]?age|ttl|expire[_-]?after|purge[_-]?after)[A-Za-z0-9_]{0,24}[_-]?(hours|weeks|months|years))\\b' +
  '(?:\\s*:\\s*[A-Za-z0-9_<>|]+(?:\\s*[|&]\\s*[A-Za-z0-9_<>|]+)*)?\\s*[:=]\\s*([^,;)}\\]\\n#]+)',
  'i'
);

const SQL_TTL_INTERVAL_RE = new RegExp(
  '\\bINTERVAL\\s+[\'"]?(\\d+(?:\\.\\d+)?)\\s*(seconds?|minutes?|hours?|days?|weeks?|months?|years?)[\'"]?',
  'i'
);

const SQL_TTL_CONTEXT_RE = new RegExp(
  '\\b(?:DELETE|PURGE|EXPIRE|RETENTION|TTL|CLEANUP|ARCHIVE|CREATED_AT|UPDATED_AT|DELETED_AT|EXPIRES_AT)\\b',
  'i'
);

const SCHEMA_EXPIRES_DURATION_RE = new RegExp(
  '\\b(?:expires|expireAfter|retention|retentionPeriod|ttl)\\s*[:=]\\s*[\'"](\\d+(?:\\.\\d+)?)\\s*([smhdwy]|seconds?|minutes?|hours?|days?|weeks?|months?|years?)[\'"]',
  'i'
);

const INDEFINITE_RETENTION_VALUE_RE = new RegExp(
  '^(?:Infinity|Number\\.POSITIVE_INFINITY|-1|[\'"](?:never|forever|indefinite|unlimited|none)[\'"])$',
  'i'
);

// ---------------------------------------------------------------------------
// Generic Utilities
// ---------------------------------------------------------------------------

function toPosixRel(absRoot, fullPath) {
  return path.relative(absRoot, fullPath).replace(/\\/g, '/');
}

function clampUtf8(str, maxBytes) {
  if (typeof str !== 'string') return '';
  if (Buffer.byteLength(str, 'utf8') <= maxBytes) return str;
  let out = '';
  let used = 0;
  for (const ch of str) {
    const b = Buffer.byteLength(ch, 'utf8');
    if (used + b > maxBytes) break;
    out += ch;
    used += b;
  }
  return out;
}

function roundDays(days) {
  if (!Number.isFinite(days)) return days;
  return Math.round(days * 100) / 100;
}

function durationToDays(value, unitRaw) {
  const num = Number(value);
  if (!Number.isFinite(num) || num < 0) return null;
  const u = String(unitRaw || '').trim().toLowerCase();
  if (/^(?:s|sec|secs|second|seconds)$/.test(u)) return roundDays(num / 86400);
  if (/^(?:m|min|mins|minute|minutes)$/.test(u)) return roundDays(num / 1440);
  if (/^(?:h|hr|hrs|hour|hours)$/.test(u)) return roundDays(num / 24);
  if (/^(?:d|day|days)$/.test(u)) return roundDays(num);
  if (/^(?:w|wk|wks|week|weeks)$/.test(u)) return roundDays(num * 7);
  if (/^(?:mo|mos|month|months)$/.test(u)) return roundDays(num * 30);
  if (/^(?:y|yr|yrs|year|years)$/.test(u)) return roundDays(num * 365);
  return null;
}

// Safely evaluates simple constant numeric expressions such as `365`, `365 * 24 * 60 * 60`,
// `1_000 * 60 * 60 * 24 * 90`, or `(30 * 86400)` without eval/Function.
function evaluateSafeNumericExpr(rawExpr) {
  if (typeof rawExpr !== 'string') return null;
  let s = rawExpr.trim();
  if (!s || s.length > 96) return null;
  // Strip trailing inline comments or type assertions (`as const`).
  s = s.replace(/\s+as\s+\w+$/i, '').replace(/[;,\s]+$/, '').trim();
  if (!s) return null;

  if (INDEFINITE_RETENTION_VALUE_RE.test(s)) {
    return Infinity;
  }

  // Strip numeric separators like `86_400` and wrapping parentheses.
  const cleaned = s.replace(/(\d)_(\d)/g, '$1$2').replace(/\s+/g, '');
  if (!/^[0-9.*\/+\-()]+$/.test(cleaned)) {
    return null;
  }
  // Reject empty or consecutive invalid operators.
  if (/[*\/]{2,}|[+\-]{3,}/.test(cleaned)) {
    return null;
  }

  // Tiny recursive-descent arithmetic parser (+, -, *, /, unary +, -, parentheses).
  let idx = 0;
  let steps = 0;

  const parseExpr = () => {
    let val = parseTerm();
    if (val === null) return null;
    while (idx < cleaned.length && (cleaned[idx] === '+' || cleaned[idx] === '-')) {
      if (++steps > 64) return null;
      const op = cleaned[idx++];
      const rhs = parseTerm();
      if (rhs === null) return null;
      val = op === '+' ? val + rhs : val - rhs;
    }
    return val;
  };

  const parseTerm = () => {
    let val = parseFactor();
    if (val === null) return null;
    while (idx < cleaned.length && (cleaned[idx] === '*' || cleaned[idx] === '/')) {
      if (++steps > 64) return null;
      const op = cleaned[idx++];
      const rhs = parseFactor();
      if (rhs === null) return null;
      if (op === '/') {
        if (rhs === 0) return null;
        val = val / rhs;
      } else {
        val = val * rhs;
      }
    }
    return val;
  };

  const parseFactor = () => {
    if (++steps > 64) return null;
    if (idx >= cleaned.length) return null;
    if (cleaned[idx] === '+') {
      idx += 1;
      return parseFactor();
    }
    if (cleaned[idx] === '-') {
      idx += 1;
      const inner = parseFactor();
      return inner === null ? null : -inner;
    }
    if (cleaned[idx] === '(') {
      idx += 1;
      const inner = parseExpr();
      if (inner === null || cleaned[idx] !== ')') return null;
      idx += 1;
      return inner;
    }
    const start = idx;
    let sawDot = false;
    while (idx < cleaned.length && ((cleaned[idx] >= '0' && cleaned[idx] <= '9') || cleaned[idx] === '.')) {
      if (cleaned[idx] === '.') {
        if (sawDot) return null;
        sawDot = true;
      }
      idx += 1;
    }
    if (idx === start) return null;
    const num = Number(cleaned.slice(start, idx));
    return Number.isFinite(num) ? num : null;
  };

  const result = parseExpr();
  if (result === null || idx !== cleaned.length || !Number.isFinite(result)) {
    return null;
  }
  return result;
}

function isTestFilePath(relPosix) {
  const parts = relPosix.split('/');
  if (parts.some((p) => TEST_DIR_NAMES.has(p.toLowerCase()))) return true;
  const base = parts[parts.length - 1] || '';
  return (
    /\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(base) ||
    /_test\.go$/i.test(base) ||
    /^test_.*\.py$/i.test(base) ||
    /Tests?\.swift$/i.test(base)
  );
}

function formatSafeReportedPath(absRoot, targetPath) {
  const rel = toPosixRel(absRoot, targetPath);
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    return rel;
  }
  return path.basename(targetPath);
}

function isRegexDefinitionLine(trimmedLine) {
  if (!trimmedLine) return false;
  return (
    /\bnew\s+RegExp\s*\(/.test(trimmedLine) ||
    /^(?:const|let|var)\s+[A-Z0-9_]+_RE\s*=/.test(trimmedLine) ||
    /^\s*(?:regex|pattern)\s*:\s*(?:new\s+RegExp|\/)/.test(trimmedLine)
  );
}

function canPrecedingCharStartRegex(prevNonWs) {
  return !prevNonWs || /[=(,:;[!&|?{}\n+\-*~^%<>]/.test(prevNonWs);
}

// Strips C-style (`/* */`, `//`), SQL (`--`), and hash (`#`) comments while preserving line
// count, string literals, and JS/TS regex literals so line numbers remain exact and quotes
// inside regex character classes (e.g. `/['"`]/`) never corrupt string tracking.
function stripCommentsPreserveLines(text, ext = '.js') {
  const src = String(text || '').replace(/\r\n/g, '\n');
  const isHashCommentLang = ext === '.py' || ext === '.rb' || ext === '.yaml' || ext === '.yml' || ext === '.tf';
  const isSql = ext === '.sql';
  const supportsRegexLiterals = ext === '.js' || ext === '.cjs' || ext === '.mjs' || ext === '.ts' || ext === '.tsx' || ext === '.jsx';
  let out = '';
  let i = 0;
  let quote = '';
  let inBlockComment = false;
  let prevNonWs = '';

  while (i < src.length) {
    const ch = src[i];
    const next = src[i + 1] || '';

    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false;
        out += '  ';
        i += 2;
        continue;
      }
      out += ch === '\n' ? '\n' : ' ';
      i += 1;
      continue;
    }

    if (quote) {
      out += ch;
      if (ch === '\\' && i + 1 < src.length) {
        out += src[i + 1];
        i += 2;
        continue;
      }
      if (ch === quote || (ch === '\n' && quote !== '`')) {
        quote = '';
        prevNonWs = ch === '\n' ? '\n' : '"';
      }
      i += 1;
      continue;
    }

    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
      out += ch;
      i += 1;
      continue;
    }

    if (!isHashCommentLang && ch === '/' && next === '*') {
      inBlockComment = true;
      out += '  ';
      i += 2;
      continue;
    }

    if (!isHashCommentLang && ch === '/' && next === '/') {
      while (i < src.length && src[i] !== '\n') {
        out += ' ';
        i += 1;
      }
      continue;
    }

    if (supportsRegexLiterals && ch === '/' && next !== '/' && next !== '*' && canPrecedingCharStartRegex(prevNonWs)) {
      // Consume regex literal on the current line (respecting `[...]` character classes and `\.`).
      let j = i + 1;
      let inCharClass = false;
      let closed = false;
      while (j < src.length && src[j] !== '\n') {
        const rc = src[j];
        if (rc === '\\' && j + 1 < src.length && src[j + 1] !== '\n') {
          j += 2;
          continue;
        }
        if (rc === '[') inCharClass = true;
        else if (rc === ']') inCharClass = false;
        else if (rc === '/' && !inCharClass) {
          closed = true;
          j += 1;
          while (j < src.length && /[a-z]/i.test(src[j])) j += 1;
          break;
        }
        j += 1;
      }
      if (closed) {
        out += src.slice(i, j);
        i = j;
        prevNonWs = ')';
        continue;
      }
    }

    if (isSql && ch === '-' && next === '-') {
      while (i < src.length && src[i] !== '\n') {
        out += ' ';
        i += 1;
      }
      continue;
    }

    if (isHashCommentLang && ch === '#') {
      while (i < src.length && src[i] !== '\n') {
        out += ' ';
        i += 1;
      }
      continue;
    }

    out += ch;
    if (ch === '\n') prevNonWs = '\n';
    else if (ch !== ' ' && ch !== '\t' && ch !== '\r') prevNonWs = ch;
    i += 1;
  }

  return out;
}

// ---------------------------------------------------------------------------
// Bounded Repository File Collector (Symlink-Safe via `lib/fs-safe.js`)
// ---------------------------------------------------------------------------

function collectPrivacyAuditFiles(absRoot, opts = {}) {
  const includeTests = Boolean(opts.includeTests);
  const maxFiles = Math.max(1, Number(opts.maxFiles) || MAX_SCAN_FILES);
  const maxDirs = Math.max(1, Number(opts.maxDirs) || MAX_SCAN_DIRS);
  const maxDepth = Math.max(1, Number(opts.maxDepth) || MAX_SCAN_DEPTH);

  const sourceFiles = [];
  const schemaFiles = [];
  const policyDocs = [];
  const privacyManifests = [];
  const appleProjectMarkers = [];
  const appleDependencyFiles = [];
  const infoPlists = [];
  const symlinkSkipped = [];

  let filesVisited = 0;
  let dirsVisited = 0;
  let walkTruncated = false;

  const walk = (dir, depth) => {
    if (depth > maxDepth) return;
    if (dirsVisited >= maxDirs || filesVisited >= maxFiles) {
      walkTruncated = true;
      return;
    }
    dirsVisited += 1;

    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const ent of entries) {
      if (filesVisited >= maxFiles) {
        walkTruncated = true;
        break;
      }

      const full = path.join(dir, ent.name);
      const rel = toPosixRel(absRoot, full);
      const lower = ent.name.toLowerCase();

      let st;
      try {
        st = fs.lstatSync(full);
      } catch {
        continue;
      }

      if (ent.isSymbolicLink() || st.isSymbolicLink()) {
        if (lower === 'privacyinfo.xcprivacy' || POLICY_DOC_NAME_RE.test(ent.name)) {
          symlinkSkipped.push(rel);
        }
        continue;
      }

      if (st.isDirectory()) {
        if (lower.endsWith('.xcodeproj') || lower.endsWith('.xcworkspace')) {
          appleProjectMarkers.push(rel);
          continue;
        }
        if (SKIP_DIRS.has(lower)) continue;
        if (!includeTests && TEST_DIR_NAMES.has(lower)) continue;
        if (lower === 'ios' || lower === 'macos') {
          appleProjectMarkers.push(rel);
        }
        walk(full, depth + 1);
        continue;
      }

      if (!st.isFile()) continue;
      filesVisited += 1;

      if (lower === 'privacyinfo.xcprivacy') {
        privacyManifests.push({ full, rel, name: ent.name });
        continue;
      }

      if (lower === 'info.plist') {
        appleProjectMarkers.push(rel);
        infoPlists.push({ full, rel, name: ent.name });
        continue;
      }

      if (lower === 'podfile' || lower === 'package.swift' || lower === 'cartfile' || lower === 'package.json') {
        if (lower === 'podfile' || lower === 'package.swift' || lower === 'cartfile') {
          appleProjectMarkers.push(rel);
        }
        appleDependencyFiles.push({ full, rel, name: ent.name });
      }

      // Policy docs in root, docs/, or legal/ (or matching exact canonical names at depth <= 2)
      const parts = rel.split('/');
      const inPolicyDir =
        parts.length === 1 ||
        (parts.length <= 3 && /^(?:docs|legal|compliance|policies)$/i.test(parts[0]));
      if (inPolicyDir && POLICY_DOC_NAME_RE.test(ent.name)) {
        policyDocs.push({ full, rel, name: ent.name });
        continue;
      }

      if (!includeTests && isTestFilePath(rel)) continue;

      const ext = path.extname(ent.name).toLowerCase();
      if (SOURCE_EXTENSIONS.has(ext)) {
        if (st.size <= MAX_FILE_BYTES) {
          sourceFiles.push({ full, rel, ext });
        }
      } else if (SCHEMA_CONFIG_EXTENSIONS.has(ext)) {
        if (st.size <= MAX_FILE_BYTES) {
          schemaFiles.push({ full, rel, ext });
        }
      }
    }
  };

  walk(absRoot, 0);

  return {
    sourceFiles,
    schemaFiles,
    policyDocs,
    privacyManifests,
    appleProjectMarkers,
    appleDependencyFiles,
    infoPlists,
    symlinkSkipped,
    filesVisited,
    walkTruncated,
  };
}

function readPolicyDocEntries(policyFileEntries) {
  const docs = [];
  for (const entry of policyFileEntries) {
    if (typeof entry.text === 'string') {
      docs.push({ rel: entry.rel, text: entry.text });
      continue;
    }
    try {
      const text = readRegularFileSafe(entry.full, {
        maxBytes: MAX_POLICY_BYTES,
        encoding: 'utf8',
        label: entry.rel,
      });
      docs.push({ rel: entry.rel, text });
    } catch {
      // Skip unreadable/oversized/symlinked docs safely
    }
  }
  return docs;
}

// ---------------------------------------------------------------------------
// 1. Apple `PrivacyInfo.xcprivacy` Deterministic XML Plist Parser & Verifier
// ---------------------------------------------------------------------------

function decodeXmlEntities(text) {
  return String(text || '').replace(
    /&(amp|lt|gt|quot|apos|#x[0-9a-fA-F]+|#[0-9]+);/g,
    (match, entity) => {
      if (entity === 'amp') return '&';
      if (entity === 'lt') return '<';
      if (entity === 'gt') return '>';
      if (entity === 'quot') return '"';
      if (entity === 'apos') return '\'';
      if (entity.startsWith('#x') || entity.startsWith('#X')) {
        const cp = parseInt(entity.slice(2), 16);
        return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : match;
      }
      if (entity.startsWith('#')) {
        const cp = parseInt(entity.slice(1), 10);
        return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : match;
      }
      return match;
    }
  );
}

function tokenizeXmlPlist(xmlText) {
  const src = String(xmlText || '');
  if (/<!ENTITY\b/i.test(src)) {
    return { ok: false, tokens: [], errors: ['XML <!ENTITY> declarations are disallowed in plist files'] };
  }

  // Remove XML comments cleanly while rejecting unterminated comments.
  let cleaned = '';
  let i = 0;
  while (i < src.length) {
    if (src.startsWith('<!--', i)) {
      const end = src.indexOf('-->', i + 4);
      if (end === -1) {
        return { ok: false, tokens: [], errors: ['Unterminated XML comment in plist'] };
      }
      i = end + 3;
      continue;
    }
    cleaned += src[i];
    i += 1;
  }

  const tokens = [];
  let pos = 0;
  while (pos < cleaned.length) {
    if (tokens.length >= MAX_PLIST_TOKENS) {
      return { ok: false, tokens: [], errors: ['Plist exceeded maximum token budget'] };
    }
    const ch = cleaned[pos];
    if (ch === '<') {
      // Skip XML processing instruction <?xml ...?> or <!DOCTYPE ...>
      if (cleaned.startsWith('<?', pos)) {
        const end = cleaned.indexOf('?>', pos + 2);
        if (end === -1) return { ok: false, tokens: [], errors: ['Unterminated XML declaration'] };
        pos = end + 2;
        continue;
      }
      if (cleaned.startsWith('<!DOCTYPE', pos) || cleaned.startsWith('<!doctype', pos)) {
        const end = cleaned.indexOf('>', pos + 9);
        if (end === -1) return { ok: false, tokens: [], errors: ['Unterminated DOCTYPE declaration'] };
        pos = end + 1;
        continue;
      }
      const closeIdx = cleaned.indexOf('>', pos + 1);
      if (closeIdx === -1) {
        return { ok: false, tokens: [], errors: ['Unterminated XML tag in plist'] };
      }
      const rawTag = cleaned.slice(pos + 1, closeIdx).trim();
      pos = closeIdx + 1;
      if (!rawTag) {
        return { ok: false, tokens: [], errors: ['Empty XML tag <> in plist'] };
      }
      if (rawTag.startsWith('/')) {
        const tagName = rawTag.slice(1).trim().toLowerCase();
        tokens.push({ type: 'close', tag: tagName });
      } else if (rawTag.endsWith('/')) {
        const tagName = rawTag.slice(0, -1).trim().split(/\s+/)[0].toLowerCase();
        tokens.push({ type: 'self', tag: tagName });
      } else {
        const tagName = rawTag.split(/\s+/)[0].toLowerCase();
        tokens.push({ type: 'open', tag: tagName });
      }
    } else {
      const nextTag = cleaned.indexOf('<', pos);
      const textChunk = nextTag === -1 ? cleaned.slice(pos) : cleaned.slice(pos, nextTag);
      pos = nextTag === -1 ? cleaned.length : nextTag;
      if (textChunk.trim().length > 0) {
        tokens.push({ type: 'text', value: decodeXmlEntities(textChunk) });
      }
    }
  }

  return { ok: true, tokens, errors: [] };
}

function parseXmlPlist(xmlText) {
  const lex = tokenizeXmlPlist(xmlText);
  if (!lex.ok) {
    return { ok: false, value: null, errors: lex.errors };
  }

  const { tokens } = lex;
  let pos = 0;
  const errors = [];

  const peek = () => tokens[pos] || null;
  const consume = () => tokens[pos++] || null;

  function parseScalarText(tagName) {
    let text = '';
    while (peek() && peek().type === 'text') {
      text += consume().value;
    }
    const closing = consume();
    if (!closing || closing.type !== 'close' || closing.tag !== tagName) {
      errors.push(`Expected </${tagName}> closing tag`);
      return null;
    }
    return text.trim();
  }

  function parseValue(depth) {
    if (errors.length > 0) return null;
    if (depth > MAX_PLIST_DEPTH) {
      errors.push(`Plist nesting exceeded maximum depth (${MAX_PLIST_DEPTH})`);
      return null;
    }
    const tok = consume();
    if (!tok) {
      errors.push('Unexpected end of plist');
      return null;
    }

    if (tok.type === 'self') {
      if (tok.tag === 'true') return true;
      if (tok.tag === 'false') return false;
      if (tok.tag === 'string') return '';
      if (tok.tag === 'array') return [];
      if (tok.tag === 'dict') return {};
      if (tok.tag === 'data' || tok.tag === 'date') return '';
      errors.push(`Unsupported self-closing plist tag <${tok.tag}/>`);
      return null;
    }

    if (tok.type !== 'open') {
      errors.push(`Unexpected token while parsing plist value (${tok.type})`);
      return null;
    }

    switch (tok.tag) {
      case 'dict': {
        const obj = {};
        while (peek() && errors.length === 0) {
          if (peek().type === 'close' && peek().tag === 'dict') {
            consume();
            return obj;
          }
          const keyOpen = consume();
          if (!keyOpen || keyOpen.type !== 'open' || keyOpen.tag !== 'key') {
            errors.push('Expected <key> inside <dict>');
            return obj;
          }
          const keyName = parseScalarText('key');
          if (keyName === null || errors.length > 0) return obj;
          const val = parseValue(depth + 1);
          if (errors.length > 0) return obj;
          if (!FORBIDDEN_KEYS.has(keyName)) {
            obj[keyName] = val;
          }
        }
        if (errors.length === 0) errors.push('Unterminated <dict> in plist');
        return obj;
      }

      case 'array': {
        const arr = [];
        while (peek() && errors.length === 0) {
          if (peek().type === 'close' && peek().tag === 'array') {
            consume();
            return arr;
          }
          const item = parseValue(depth + 1);
          if (errors.length > 0) return arr;
          arr.push(item);
        }
        if (errors.length === 0) errors.push('Unterminated <array> in plist');
        return arr;
      }

      case 'string':
      case 'date':
      case 'data':
        return parseScalarText(tok.tag);

      case 'integer': {
        const raw = parseScalarText('integer');
        if (raw === null) return null;
        const n = Number.parseInt(raw, 10);
        return Number.isNaN(n) ? raw : n;
      }

      case 'real': {
        const raw = parseScalarText('real');
        if (raw === null) return null;
        const n = Number.parseFloat(raw);
        return Number.isNaN(n) ? raw : n;
      }

      case 'true': {
        const closing = consume();
        if (!closing || closing.type !== 'close' || closing.tag !== 'true') {
          errors.push('Expected </true>');
        }
        return true;
      }

      case 'false': {
        const closing = consume();
        if (!closing || closing.type !== 'close' || closing.tag !== 'false') {
          errors.push('Expected </false>');
        }
        return false;
      }

      default:
        errors.push(`Unsupported plist element <${tok.tag}>`);
        return null;
    }
  }

  // Expect outer <plist> element
  const first = consume();
  if (!first) {
    return { ok: false, value: null, errors: ['Empty plist document'] };
  }
  if (first.type === 'self' && first.tag === 'plist') {
    return { ok: true, value: {}, errors: [] };
  }
  if (first.type !== 'open' || first.tag !== 'plist') {
    return { ok: false, value: null, errors: ['Root element must be <plist>'] };
  }

  let rootValue = {};
  if (peek() && !(peek().type === 'close' && peek().tag === 'plist')) {
    rootValue = parseValue(1);
  }
  const endPlist = consume();
  if (!endPlist || endPlist.type !== 'close' || endPlist.tag !== 'plist') {
    errors.push('Expected closing </plist> tag');
  }

  return {
    ok: errors.length === 0,
    value: rootValue,
    errors,
  };
}

function parsePrivacyManifest(xmlText, fileRel = 'PrivacyInfo.xcprivacy') {
  const parsed = parseXmlPlist(xmlText);
  if (!parsed.ok || !isPlainObject(parsed.value)) {
    return {
      ok: false,
      file: scrubString(fileRel, 128),
      errors: parsed.errors.length > 0 ? parsed.errors : ['PrivacyInfo.xcprivacy root value must be a <dict>'],
      tracking: false,
      trackingDeclared: false,
      trackingDomains: [],
      collectedDataTypes: [],
      accessedApiTypes: [],
    };
  }

  const root = parsed.value;
  const trackingDeclared = Object.prototype.hasOwnProperty.call(root, 'NSPrivacyTracking');
  const tracking = Boolean(root.NSPrivacyTracking === true);

  const trackingDomains = Array.isArray(root.NSPrivacyTrackingDomains)
    ? root.NSPrivacyTrackingDomains.filter((d) => typeof d === 'string' && d.trim()).map((d) => d.trim())
    : [];

  const collectedDataTypes = Array.isArray(root.NSPrivacyCollectedDataTypes)
    ? root.NSPrivacyCollectedDataTypes.filter(isPlainObject).map((entry) => ({
        type: typeof entry.NSPrivacyCollectedDataType === 'string' ? entry.NSPrivacyCollectedDataType.trim() : '',
        linked: Boolean(entry.NSPrivacyCollectedDataTypeLinked),
        tracking: Boolean(entry.NSPrivacyCollectedDataTypeTracking),
        purposes: Array.isArray(entry.NSPrivacyCollectedDataTypePurposes)
          ? entry.NSPrivacyCollectedDataTypePurposes.filter((p) => typeof p === 'string').map((p) => p.trim())
          : [],
      }))
    : [];

  const accessedApiTypes = Array.isArray(root.NSPrivacyAccessedAPITypes)
    ? root.NSPrivacyAccessedAPITypes.filter(isPlainObject).map((entry) => ({
        apiType: typeof entry.NSPrivacyAccessedAPIType === 'string'
          ? scrubString(entry.NSPrivacyAccessedAPIType.trim(), 96)
          : '',
        reasons: Array.isArray(entry.NSPrivacyAccessedAPITypeReasons)
          ? entry.NSPrivacyAccessedAPITypeReasons
              .filter((r) => typeof r === 'string')
              .map((r) => scrubString(r.trim(), 48))
              .filter(Boolean)
          : [],
      }))
    : [];

  return {
    ok: true,
    file: scrubString(fileRel, 128),
    errors: [],
    tracking,
    trackingDeclared,
    trackingDomains,
    collectedDataTypes,
    accessedApiTypes,
  };
}

function auditPrivacyManifest(rootOrOpts = {}, preCollected = null) {
  const opts = typeof rootOrOpts === 'string' ? { root: rootOrOpts } : (isPlainObject(rootOrOpts) ? rootOrOpts : {});
  const absRoot = path.resolve(opts.root || process.cwd());
  const collected = preCollected || collectPrivacyAuditFiles(absRoot, opts);

  const manifests = [];
  const findings = [];
  const detectedApis = new Map(); // category -> { shortName, category, locations[] }
  const detectedTrackingSdks = new Map(); // id -> { id, label, locations[] }
  const detectedCollectionSdks = new Map(); // id -> { id, locations[] }
  let hasAttCall = false;
  let hasTrackingUsageDescription = false;

  // 1. Parse all discovered PrivacyInfo.xcprivacy files
  for (const mf of collected.privacyManifests) {
    try {
      const xml = readRegularFileSafe(mf.full, {
        maxBytes: MAX_PLIST_BYTES,
        encoding: 'utf8',
        label: mf.rel,
      });
      const parsed = parsePrivacyManifest(xml, mf.rel);
      manifests.push(parsed);
      if (!parsed.ok) {
        const safeRel = scrubString(mf.rel, 128);
        findings.push({
          severity: 'FAIL',
          kind: 'apple-privacy-manifest-invalid',
          domain: 'apple-app-store',
          location: safeRel,
          message: `Malformed PrivacyInfo.xcprivacy at ${safeRel}: ${scrubString(parsed.errors[0] || 'invalid XML plist', 120)}`,
        });
      }
    } catch (err) {
      const safeRel = scrubString(mf.rel, 128);
      findings.push({
        severity: 'FAIL',
        kind: 'apple-privacy-manifest-unreadable',
        domain: 'apple-app-store',
        location: safeRel,
        message: `Unable to read PrivacyInfo.xcprivacy at ${safeRel}: ${scrubString((err && err.code) || 'READ_ERROR', 48)}`,
      });
    }
  }

  // 2. Check Info.plist for NSUserTrackingUsageDescription
  for (const ip of collected.infoPlists) {
    try {
      const xml = readRegularFileSafe(ip.full, {
        maxBytes: MAX_PLIST_BYTES,
        encoding: 'utf8',
        label: ip.rel,
      });
      const parsed = parseXmlPlist(xml);
      if (parsed.ok && isPlainObject(parsed.value) && typeof parsed.value.NSUserTrackingUsageDescription === 'string' && parsed.value.NSUserTrackingUsageDescription.trim()) {
        hasTrackingUsageDescription = true;
      }
    } catch {
      // ignore unreadable Info.plist
    }
  }

  // 3. Scan source files for Apple Required Reason APIs, ATT, and tracking/collection SDKs
  const hasAppleContext =
    manifests.length > 0 ||
    collected.appleProjectMarkers.length > 0 ||
    collected.sourceFiles.some((f) => f.ext === '.swift' || f.ext === '.m' || f.ext === '.mm');

  const recordApiHit = (spec, location) => {
    if (!detectedApis.has(spec.category)) {
      detectedApis.set(spec.category, {
        category: spec.category,
        shortName: spec.shortName,
        locations: [],
      });
    }
    const rec = detectedApis.get(spec.category);
    if (!rec.locations.includes(location) && rec.locations.length < 8) {
      rec.locations.push(location);
    }
  };

  const recordTrackingSdk = (det, location) => {
    if (!detectedTrackingSdks.has(det.id)) {
      detectedTrackingSdks.set(det.id, {
        id: det.id,
        label: det.label,
        locations: [],
      });
    }
    const rec = detectedTrackingSdks.get(det.id);
    if (!rec.locations.includes(location) && rec.locations.length < 8) {
      rec.locations.push(location);
    }
  };

  const recordCollectionSdk = (det, location) => {
    if (!detectedCollectionSdks.has(det.id)) {
      detectedCollectionSdks.set(det.id, { id: det.id, locations: [] });
    }
    const rec = detectedCollectionSdks.get(det.id);
    if (!rec.locations.includes(location) && rec.locations.length < 8) {
      rec.locations.push(location);
    }
  };

  for (const file of collected.sourceFiles) {
    let raw = '';
    try {
      raw = readRegularFileSafe(file.full, {
        maxBytes: MAX_FILE_BYTES,
        encoding: 'utf8',
        label: file.rel,
      });
    } catch {
      continue;
    }

    const stripped = stripCommentsPreserveLines(raw, file.ext);
    const lines = stripped.split('\n');
    const isAppleNative = APPLE_NATIVE_EXTENSIONS.has(file.ext);

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      const trimmed = line.trim();
      if (!trimmed || isRegexDefinitionLine(trimmed)) continue;
      const loc = `${file.rel}:${i + 1}`;

      if (/\b(?:ATTrackingManager\.requestTrackingAuthorization|requestTrackingAuthorization)\b/.test(line)) {
        hasAttCall = true;
      }

      // Required Reason APIs
      for (const spec of Object.values(APPLE_REQUIRED_REASON_APIS)) {
        const patterns = isAppleNative || !spec.appleNativeOnly
          ? spec.patterns
          : (CROSS_PLATFORM_APPLE_API_PATTERNS[spec.category] || []);
        for (const pat of patterns) {
          if (pat.test(line)) {
            recordApiHit(spec, loc);
            break;
          }
        }
      }

      // Only attribute generic web tracking pixels to Apple tracking when Apple context exists
      for (const det of APPLE_TRACKING_SDK_DETECTORS) {
        if (det.id === 'meta-pixel' && !hasAppleContext) continue;
        if (det.regex.test(line)) {
          recordTrackingSdk(det, loc);
        }
      }

      if (hasAppleContext) {
        for (const det of APPLE_COLLECTION_SDK_DETECTORS) {
          if (det.regex.test(line)) {
            recordCollectionSdk(det, loc);
          }
        }
      }
    }
  }

  // 4. Scan Apple dependency manifests (Podfile, Package.swift, Cartfile, package.json when Apple context exists)
  for (const depFile of collected.appleDependencyFiles) {
    const isPkgJson = depFile.name.toLowerCase() === 'package.json';
    if (isPkgJson && !hasAppleContext) continue;
    let raw = '';
    try {
      raw = readRegularFileSafe(depFile.full, {
        maxBytes: MAX_FILE_BYTES,
        encoding: 'utf8',
        label: depFile.rel,
      });
    } catch {
      continue;
    }
    const lines = raw.replace(/\r\n/g, '\n').split('\n');
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;
      const loc = `${depFile.rel}:${i + 1}`;
      for (const det of APPLE_TRACKING_SDK_DETECTORS) {
        if (det.regex.test(line)) {
          recordTrackingSdk(det, loc);
        }
      }
      if (hasAppleContext) {
        for (const det of APPLE_COLLECTION_SDK_DETECTORS) {
          if (det.regex.test(line)) {
            recordCollectionSdk(det, loc);
          }
        }
      }
    }
  }

  const applicable = hasAppleContext || detectedApis.size > 0;
  const validManifests = manifests.filter((m) => m.ok);

  // Aggregate declared values across valid manifests
  const declaredApiMap = new Map(); // category -> { reasons: Set, files: Set }
  let anyTrackingTrue = false;
  let anyTrackingDomains = false;
  let anyCollectedDataTypes = false;
  const allTrackingDomains = [];

  for (const m of validManifests) {
    if (m.tracking) anyTrackingTrue = true;
    if (m.trackingDomains.length > 0) {
      anyTrackingDomains = true;
      for (const d of m.trackingDomains) {
        if (!allTrackingDomains.includes(d)) allTrackingDomains.push(d);
      }
    }
    if (m.collectedDataTypes.length > 0) anyCollectedDataTypes = true;
    for (const api of m.accessedApiTypes) {
      if (!api.apiType) continue;
      if (!declaredApiMap.has(api.apiType)) {
        declaredApiMap.set(api.apiType, { reasons: new Set(), files: new Set() });
      }
      const entry = declaredApiMap.get(api.apiType);
      entry.files.add(m.file);
      for (const r of api.reasons) {
        entry.reasons.add(r);
      }
    }
  }

  const undeclaredApis = [];
  const invalidReasonCodes = [];
  const trackingContradictions = [];

  if (applicable) {
    // Missing PrivacyInfo.xcprivacy when Required Reason APIs or tracking SDKs exist in Apple project
    if (manifests.length === 0 && (detectedApis.size > 0 || detectedTrackingSdks.size > 0)) {
      const firstLoc =
        (detectedApis.size > 0 && [...detectedApis.values()][0].locations[0]) ||
        (detectedTrackingSdks.size > 0 && [...detectedTrackingSdks.values()][0].locations[0]) ||
        'codebase';
      findings.push({
        severity: 'FAIL',
        kind: 'apple-privacy-manifest-missing',
        domain: 'apple-app-store',
        location: firstLoc,
        message: `Apple Required Reason APIs or tracking SDKs detected (${firstLoc}) without a PrivacyInfo.xcprivacy manifest (App Store ITMS-91053)`,
      });
    }

    // Cross-check detected Required Reason APIs against valid manifests
    if (validManifests.length > 0) {
      for (const [category, hit] of detectedApis.entries()) {
        const declared = declaredApiMap.get(category);
        if (!declared) {
          undeclaredApis.push({
            category,
            shortName: hit.shortName,
            locations: hit.locations,
          });
          findings.push({
            severity: 'FAIL',
            kind: 'apple-required-reason-api-undeclared',
            domain: 'apple-app-store',
            apiCategory: category,
            shortName: hit.shortName,
            location: hit.locations[0],
            message: `Apple Required Reason API ${hit.shortName} (${category}) used at ${hit.locations[0]} is not declared in PrivacyInfo.xcprivacy (App Store ITMS-91053)`,
          });
        }
      }

      // Validate reason codes on every declared NSPrivacyAccessedAPIType
      for (const m of validManifests) {
        for (const api of m.accessedApiTypes) {
          const spec = Object.prototype.hasOwnProperty.call(APPLE_REQUIRED_REASON_APIS, api.apiType)
            ? APPLE_REQUIRED_REASON_APIS[api.apiType]
            : null;
          if (!api.apiType) {
            invalidReasonCodes.push({ file: m.file, apiCategory: '(missing)', reason: '(missing)' });
            findings.push({
              severity: 'FAIL',
              kind: 'apple-required-reason-code-invalid',
              domain: 'apple-app-store',
              location: m.file,
              message: `Entry in NSPrivacyAccessedAPITypes in ${m.file} is missing NSPrivacyAccessedAPIType`,
            });
            continue;
          }
          if (api.reasons.length === 0) {
            invalidReasonCodes.push({ file: m.file, apiCategory: api.apiType, reason: '(empty)' });
            findings.push({
              severity: 'FAIL',
              kind: 'apple-required-reason-code-invalid',
              domain: 'apple-app-store',
              apiCategory: api.apiType,
              location: m.file,
              message: `Declared Apple API ${api.apiType} in ${m.file} has empty NSPrivacyAccessedAPITypeReasons (App Store ITMS-91053)`,
            });
            continue;
          }
          if (spec && Array.isArray(spec.validReasons)) {
            for (const code of api.reasons) {
              const safeCode = scrubString(code, 48);
              if (!spec.validReasons.includes(safeCode)) {
                invalidReasonCodes.push({ file: m.file, apiCategory: api.apiType, reason: safeCode });
                findings.push({
                  severity: 'WARN',
                  kind: 'apple-required-reason-code-invalid',
                  domain: 'apple-app-store',
                  apiCategory: api.apiType,
                  reasonCode: safeCode,
                  location: m.file,
                  message: `Unrecognized reason code "${safeCode}" for ${spec.shortName} (${api.apiType}) in ${m.file}; expected one of ${spec.validReasons.join(', ')}`,
                });
              }
            }
          }
        }
      }

      // NSPrivacyTracking = false contradiction with bundled ad/tracking SDK or IDFA
      if (!anyTrackingTrue && detectedTrackingSdks.size > 0) {
        for (const sdk of detectedTrackingSdks.values()) {
          const c = {
            sdk: sdk.id,
            label: sdk.label,
            manifestFile: validManifests[0].file,
            location: sdk.locations[0],
          };
          trackingContradictions.push(c);
          findings.push({
            severity: 'BLOCK',
            kind: 'apple-privacy-tracking-contradiction',
            domain: 'apple-app-store',
            sdk: sdk.id,
            location: sdk.locations[0],
            message: `PrivacyInfo.xcprivacy (${validManifests[0].file}) declares NSPrivacyTracking=false, contradicting ${sdk.label} at ${sdk.locations[0]} (App Store Guideline 5.1.1/5.1.2)`,
          });
        }
      }

      // NSPrivacyTracking = true without NSPrivacyTrackingDomains or ATT
      if (anyTrackingTrue && !anyTrackingDomains) {
        findings.push({
          severity: 'WARN',
          kind: 'apple-tracking-domains-missing',
          domain: 'apple-app-store',
          location: validManifests[0].file,
          message: `PrivacyInfo.xcprivacy (${validManifests[0].file}) sets NSPrivacyTracking=true with empty NSPrivacyTrackingDomains`,
        });
      }
      if (anyTrackingTrue && !hasAttCall && !hasTrackingUsageDescription) {
        findings.push({
          severity: 'WARN',
          kind: 'apple-att-missing',
          domain: 'apple-app-store',
          location: validManifests[0].file,
          message: `NSPrivacyTracking=true in ${validManifests[0].file} without App Tracking Transparency (ATTrackingManager / NSUserTrackingUsageDescription)`,
        });
      }

      // Collection SDKs present without NSPrivacyCollectedDataTypes
      if (detectedCollectionSdks.size > 0 && !anyCollectedDataTypes) {
        const firstSdk = [...detectedCollectionSdks.values()][0];
        findings.push({
          severity: 'WARN',
          kind: 'apple-collected-data-types-empty',
          domain: 'apple-app-store',
          location: validManifests[0].file,
          message: `Analytics/crash SDK (${firstSdk.id} at ${firstSdk.locations[0]}) detected while NSPrivacyCollectedDataTypes is empty in ${validManifests[0].file}`,
        });
      }
    }
  }

  for (const sym of collected.symlinkSkipped) {
    if (sym.toLowerCase().endsWith('privacyinfo.xcprivacy')) {
      const safeSym = scrubString(sym, 160);
      findings.push({
        severity: 'WARN',
        kind: 'apple-privacy-manifest-symlink-skipped',
        domain: 'apple-app-store',
        location: safeSym,
        message: `Refused to follow symlinked PrivacyInfo.xcprivacy: ${safeSym}`,
      });
    }
  }

  const hasFail = findings.some((f) => f.severity === 'BLOCK' || f.severity === 'FAIL');
  const hasWarn = findings.some((f) => f.severity === 'WARN');

  return {
    applicable,
    gate: hasFail ? 'FAIL' : hasWarn ? 'WARN' : 'PASS',
    manifests: manifests.map((m) => ({
      file: m.file,
      ok: m.ok,
      tracking: m.tracking,
      trackingDomainCount: m.trackingDomains.length,
      collectedDataTypeCount: m.collectedDataTypes.length,
      accessedApiTypes: m.accessedApiTypes,
    })),
    detectedApis: [...detectedApis.values()],
    detectedTrackingSdks: [...detectedTrackingSdks.values()],
    detectedCollectionSdks: [...detectedCollectionSdks.values()],
    undeclaredApis,
    invalidReasonCodes,
    trackingContradictions,
    hasAttCall,
    hasTrackingUsageDescription,
    findings,
  };
}

// ---------------------------------------------------------------------------
// 2. Consent-Before-Tracker Order & Cookie/GPC Auditor
// ---------------------------------------------------------------------------

function lineHasPositiveConsentGuard(text) {
  if (!text) return false;
  if (CONSENT_CALLBACK_RE.test(text)) return true;
  if (!CONSENT_TOKEN_RE.test(text)) return false;
  if (NEGATED_CONSENT_RE.test(text)) return false;
  return true;
}

function isEarlyReturnConsentGuard(trimmedLine) {
  if (!trimmedLine) return false;
  // Match `if (!hasConsent) return;` / `if (!cookieConsent) { return; }` / `if not has_consent: return`
  // Note: CCPA GPC opt-out (`navigator.globalPrivacyControl`) does NOT satisfy GDPR opt-in consent.
  const isNegatedIf =
    /^if\s*\([^)]*\)/.test(trimmedLine) ||
    /^if\s+not\s+/.test(trimmedLine);
  if (!isNegatedIf) return false;
  const hasReturnOrThrow = /\b(?:return|throw)\b/.test(trimmedLine);
  if (!hasReturnOrThrow) return false;
  return NEGATED_CONSENT_RE.test(trimmedLine);
}

function hasInlineConsentGuardOnLine(line, matchIndex) {
  const prefix = line.slice(0, matchIndex);
  if (!prefix) return false;
  // `if (hasConsent) tracker.init(...)`, `if (hasConsent) { tracker.init(...); }`, `hasConsent && tracker.init(...)`, or ternary
  if (/(?:\bif\s*\([^)]+\)\s*\{?\s*$|&&\s*$|\?\s*$)/.test(prefix.trimEnd())) {
    return lineHasPositiveConsentGuard(prefix);
  }
  if (CONSENT_CALLBACK_RE.test(prefix)) {
    return true;
  }
  return false;
}

// Count `{` and `}` outside of string and regex literals so literals containing braces never drift scope depth.
function countBracesOutsideStrings(line) {
  let opens = 0;
  let closes = 0;
  let quote = '';
  let prevNonWs = '';
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quote) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === quote) {
        quote = '';
        prevNonWs = '"';
      }
      continue;
    }
    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '/' && line[i + 1] !== '/' && line[i + 1] !== '*' && canPrecedingCharStartRegex(prevNonWs)) {
      let j = i + 1;
      let inClass = false;
      let closed = false;
      while (j < line.length) {
        const rc = line[j];
        if (rc === '\\' && j + 1 < line.length) {
          j += 2;
          continue;
        }
        if (rc === '[') inClass = true;
        else if (rc === ']') inClass = false;
        else if (rc === '/' && !inClass) {
          closed = true;
          break;
        }
        j += 1;
      }
      if (closed) {
        i = j;
        prevNonWs = ')';
        continue;
      }
    }
    if (ch === '{') opens += 1;
    else if (ch === '}') closes += 1;
    if (ch !== ' ' && ch !== '\t') prevNonWs = ch;
  }
  return { opens, closes };
}

function leadingIndentWidth(line) {
  let width = 0;
  for (let i = 0; i < line.length; i += 1) {
    if (line[i] === ' ') width += 1;
    else if (line[i] === '\t') width += 4;
    else break;
  }
  return width;
}

function auditConsentOrderInFile(fileRel, strippedText, ext) {
  const lines = strippedText.split('\n');
  const isPython = ext === '.py';
  const fileHasConsentAnywhere = CONSENT_TOKEN_RE.test(strippedText) || CONSENT_CALLBACK_RE.test(strippedText);

  const guardedTrackers = [];
  const unguardedTrackers = [];

  // Scope stack entries:
  //   Brace languages: { depth, hasConsentGuard, earlyReturnGuard, googleConsentDefaultDenied }
  //   Python:          { indent, hasConsentGuard, earlyReturnGuard, googleConsentDefaultDenied }
  const scopeStack = [
    {
      depth: 0,
      indent: -1,
      hasConsentGuard: false,
      earlyReturnGuard: false,
      googleConsentDefaultDenied: false,
    },
  ];

  let braceDepth = 0;
  const recentNonEmpty = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const trimmed = line.trim();
    const lineNum = i + 1;

    if (!trimmed) continue;

    if (isPython) {
      const indent = leadingIndentWidth(line);
      while (scopeStack.length > 1 && indent <= scopeStack[scopeStack.length - 1].indent) {
        scopeStack.pop();
      }
    } else {
      // Handle leading closing braces on this line before evaluating statements on it
      const leadingCloseMatch = /^\s*(\}+)/.exec(line);
      const leadingCloses = leadingCloseMatch ? leadingCloseMatch[1].length : 0;
      if (leadingCloses > 0) {
        braceDepth = Math.max(0, braceDepth - leadingCloses);
        while (scopeStack.length > 1 && scopeStack[scopeStack.length - 1].depth > braceDepth) {
          scopeStack.pop();
        }
      }
    }

    const currentScope = scopeStack[scopeStack.length - 1];

    // Skip regex definition lines (e.g., scanner modules)
    if (!isRegexDefinitionLine(trimmed)) {
      // Check early-return guard in current scope (`if (!hasConsent) return;`)
      if (isEarlyReturnConsentGuard(trimmed)) {
        currentScope.earlyReturnGuard = true;
      }

      // Check Google Consent Mode v2 default-denied call on this line (or 4-line snippet)
      const windowSnippet = lines.slice(i, Math.min(lines.length, i + 5)).join(' ');
      if (/\bgtag\s*\(\s*['"]consent['"]/.test(line) && GOOGLE_CONSENT_DEFAULT_DENIED_RE.test(windowSnippet)) {
        currentScope.googleConsentDefaultDenied = true;
      }

      // Check tracker initializations
      for (const det of TRACKER_INIT_DETECTORS) {
        const match = det.regex.exec(line);
        if (!match) continue;

        const scopeGuarded = scopeStack.some((s) => s.hasConsentGuard || s.earlyReturnGuard);
        const inlineGuarded = hasInlineConsentGuardOnLine(line, match.index);
        const optOutDefaultGuarded =
          Boolean(det.allowOptOutDefault) &&
          POSTHOG_OPT_OUT_DEFAULT_RE.test(extractBalancedCallSnippet(lines, i, match.index, 12));
        const googleConsentGuarded =
          Boolean(det.allowGoogleConsentMode) &&
          scopeStack.some((s) => s.googleConsentDefaultDenied);

        const isGuarded = scopeGuarded || inlineGuarded || optOutDefaultGuarded || googleConsentGuarded;
        const record = {
          tracker: det.id,
          category: det.category,
          location: `${fileRel}:${lineNum}`,
          guarded: isGuarded,
          guardMechanism: scopeGuarded
            ? 'consent-scope'
            : inlineGuarded
              ? 'inline-consent-guard'
              : optOutDefaultGuarded
                ? 'opt-out-by-default'
                : googleConsentGuarded
                  ? 'google-consent-mode-v2'
                  : 'none',
          laterConsentCueInFile: !isGuarded && fileHasConsentAnywhere,
        };

        if (isGuarded) {
          guardedTrackers.push(record);
        } else {
          unguardedTrackers.push(record);
        }
      }
    }

    // Update scope stack for blocks opened on this line
    if (isPython) {
      if (trimmed.endsWith(':')) {
        const headerContext = [...recentNonEmpty.slice(-2), trimmed].join(' ');
        const hasGuard = lineHasPositiveConsentGuard(headerContext);
        scopeStack.push({
          depth: scopeStack.length,
          indent: leadingIndentWidth(line),
          hasConsentGuard: hasGuard,
          earlyReturnGuard: false,
          googleConsentDefaultDenied: false,
        });
      }
    } else {
      const leadingCloseMatch = /^\s*(\}+)/.exec(line);
      const leadingCloses = leadingCloseMatch ? leadingCloseMatch[1].length : 0;
      const { opens, closes } = countBracesOutsideStrings(line);
      const remainingCloses = Math.max(0, closes - leadingCloses);
      const netChange = opens - remainingCloses;

      if (opens > 0) {
        const headerContext = [...recentNonEmpty.slice(-2), trimmed].join(' ');
        // Only treat `{` as opening a consent-guarded block when header is a conditional or consent callback
        const isBlockConditionalOrCallback =
          /\bif\s*\(/.test(headerContext) ||
          CONSENT_CALLBACK_RE.test(headerContext) ||
          /\b(?:else\s+if)\s*\(/.test(headerContext) ||
          /\b(?:function|const|let|var)\s+[A-Za-z0-9_$]*[Cc]onsent[A-Za-z0-9_$]*/.test(headerContext);
        const hasGuard = isBlockConditionalOrCallback && lineHasPositiveConsentGuard(headerContext);

        // If `{` opens and closes on the same line (`if (hasConsent) { init(); }`), inline guard
        // already handled same-line calls; only push unclosed blocks onto the stack.
        if (netChange > 0) {
          for (let k = 0; k < netChange; k += 1) {
            braceDepth += 1;
            scopeStack.push({
              depth: braceDepth,
              indent: -1,
              hasConsentGuard: k === 0 ? hasGuard : false,
              earlyReturnGuard: false,
              googleConsentDefaultDenied: false,
            });
          }
        }
      }

      if (netChange < 0) {
        braceDepth = Math.max(0, braceDepth + netChange);
        while (scopeStack.length > 1 && scopeStack[scopeStack.length - 1].depth > braceDepth) {
          scopeStack.pop();
        }
      }
    }

    if (/[;{}]$/.test(trimmed)) {
      // Completed statement or block boundary: never bleed prior guards into subsequent functions/blocks.
      recentNonEmpty.length = 0;
    } else {
      recentNonEmpty.push(trimmed);
      if (recentNonEmpty.length > 4) recentNonEmpty.shift();
    }
  }

  return { guardedTrackers, unguardedTrackers };
}

function inspectCookieCall(cookieName, snippet, isDocumentCookie, location) {
  if (!cookieName || !SESSION_COOKIE_NAME_RE.test(cookieName)) {
    return null;
  }

  const missingFlags = [];
  const explicitInsecureFlags = [];

  if (isDocumentCookie) {
    // Browser client-side cookies can never carry HttpOnly
    missingFlags.push('HttpOnly');
    if (!/;\s*secure\b/i.test(snippet)) missingFlags.push('Secure');
    if (!/;\s*samesite\s*=\s*(?:lax|strict|none)/i.test(snippet)) missingFlags.push('SameSite');
  } else if (/set-cookie/i.test(snippet) && !/\b(?:httpOnly|sameSite)\s*:/i.test(snippet)) {
    // Raw Set-Cookie header string
    if (!/;\s*httponly\b/i.test(snippet)) missingFlags.push('HttpOnly');
    if (!/;\s*secure\b/i.test(snippet)) missingFlags.push('Secure');
    if (!/;\s*samesite\s*=\s*(?:lax|strict|none)/i.test(snippet)) missingFlags.push('SameSite');
  } else {
    // Framework cookie options object form (httpOnly, secure, sameSite)
    const httpOnlyFalse = /\bhttpOnly\s*:\s*false\b|\bhttponly\s*=\s*False\b/i.test(snippet);
    const secureFalse = /\bsecure\s*:\s*false\b|\bsecure\s*=\s*False\b/i.test(snippet);
    const hasHttpOnly = /\bhttpOnly\s*:\s*(?!false\b)[^,}\s]+|\bhttponly\s*=\s*True\b/i.test(snippet);
    const hasSecure = /\bsecure\s*:\s*(?!false\b)[^,}\s]+|\bsecure\s*=\s*True\b/i.test(snippet);
    const hasSameSite = /\bsameSite\s*:\s*(?!false\b)[^,}\s]+|\bsamesite\s*=\s*['"](?:lax|strict|none)['"]/i.test(snippet);

    if (httpOnlyFalse) explicitInsecureFlags.push('HttpOnly=false');
    else if (!hasHttpOnly) missingFlags.push('HttpOnly');

    if (secureFalse) explicitInsecureFlags.push('Secure=false');
    else if (!hasSecure) missingFlags.push('Secure');

    if (!hasSameSite) missingFlags.push('SameSite');
  }

  // SameSite=None requires Secure
  const sameSiteNone = /samesite\s*(?:=|:)\s*['"]?none['"]?/i.test(snippet);
  const lacksSecure = missingFlags.includes('Secure') || explicitInsecureFlags.includes('Secure=false');

  if (missingFlags.length === 0 && explicitInsecureFlags.length === 0 && !(sameSiteNone && lacksSecure)) {
    return {
      cookieName: scrubString(cookieName, 64),
      location,
      secure: true,
      missingFlags: [],
      explicitInsecureFlags: [],
    };
  }

  return {
    cookieName: scrubString(cookieName, 64),
    location,
    secure: false,
    missingFlags,
    explicitInsecureFlags,
    sameSiteNoneWithoutSecure: Boolean(sameSiteNone && lacksSecure),
  };
}

function extractBalancedCallSnippet(lines, startLineIdx, startCol, maxLines = 12) {
  const chunk = lines.slice(startLineIdx, Math.min(lines.length, startLineIdx + maxLines)).join('\n');
  const openIdx = chunk.indexOf('(', startCol);
  if (openIdx === -1) return lines[startLineIdx] || '';

  let depth = 0;
  let quote = '';
  for (let i = openIdx; i < chunk.length; i += 1) {
    const ch = chunk[i];
    if (quote) {
      if (ch === '\\' && i + 1 < chunk.length) {
        i += 1;
        continue;
      }
      if (ch === quote || (ch === '\n' && quote !== '`')) {
        quote = '';
      }
      continue;
    }
    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(') depth += 1;
    else if (ch === ')') {
      depth -= 1;
      if (depth === 0) {
        return chunk.slice(startCol, i + 1);
      }
    }
  }
  return chunk.slice(startCol);
}

function auditCookiesAndGpcInFile(fileRel, strippedText) {
  const lines = strippedText.split('\n');
  const checkedCookies = [];
  const insecureCookies = [];
  const gpcLocations = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || isRegexDefinitionLine(trimmed)) continue;
    const loc = `${fileRel}:${i + 1}`;

    // GPC checks
    if (GPC_CLIENT_RE.test(line) || GPC_SERVER_RE.test(line) || GPC_GENERIC_RE.test(line)) {
      if (gpcLocations.length < 8) gpcLocations.push(loc);
    }

    // 1. Framework cookie helper call (Express / Fastify / Flask / Django)
    const resCookieMatch = RES_COOKIE_CALL_RE.exec(line);
    if (resCookieMatch) {
      const cookieName = resCookieMatch[1].trim();
      const snippet = extractBalancedCallSnippet(lines, i, resCookieMatch.index, 12);
      const result = inspectCookieCall(cookieName, snippet, false, loc);
      if (result) {
        checkedCookies.push(result);
        if (!result.secure) insecureCookies.push(result);
      }
      continue;
    }

    // 2. HTTP Set-Cookie response header call
    const headerMatch = SET_COOKIE_HEADER_RE.exec(line);
    if (headerMatch) {
      const snippet = extractBalancedCallSnippet(lines, i, headerMatch.index, 6);
      const afterComma = snippet.slice(snippet.indexOf(',') + 1);
      const nameMatch = /['"`]([A-Za-z0-9_.-]{1,64})\s*=/.exec(afterComma);
      if (nameMatch) {
        const result = inspectCookieCall(nameMatch[1], snippet, false, loc);
        if (result) {
          checkedCookies.push(result);
          if (!result.secure) insecureCookies.push(result);
        }
      }
      continue;
    }

    // 3. Browser client-side cookie assignment
    const docCookieMatch = DOCUMENT_COOKIE_ASSIGN_RE.exec(line);
    if (docCookieMatch) {
      const rhs = docCookieMatch[1];
      const nameMatch = /['"`]([A-Za-z0-9_.-]{1,64})\s*=/.exec(rhs);
      if (nameMatch) {
        const result = inspectCookieCall(nameMatch[1], line, true, loc);
        if (result) {
          checkedCookies.push(result);
          if (!result.secure) insecureCookies.push(result);
        }
      }
    }
  }

  return { checkedCookies, insecureCookies, gpcLocations };
}

function auditConsentAndCookies(rootOrOpts = {}, preCollected = null, preReadPolicyDocs = null) {
  const opts = typeof rootOrOpts === 'string' ? { root: rootOrOpts } : (isPlainObject(rootOrOpts) ? rootOrOpts : {});
  const absRoot = path.resolve(opts.root || process.cwd());
  const collected = preCollected || collectPrivacyAuditFiles(absRoot, opts);
  const policyDocs = preReadPolicyDocs || readPolicyDocEntries(collected.policyDocs);

  const guardedTrackers = [];
  const unguardedTrackers = [];
  const checkedCookies = [];
  const insecureCookies = [];
  const gpcLocations = [];
  const findings = [];

  for (const file of collected.sourceFiles) {
    let raw = '';
    try {
      raw = readRegularFileSafe(file.full, {
        maxBytes: MAX_FILE_BYTES,
        encoding: 'utf8',
        label: file.rel,
      });
    } catch {
      continue;
    }

    const stripped = stripCommentsPreserveLines(raw, file.ext);
    const consentRes = auditConsentOrderInFile(file.rel, stripped, file.ext);
    guardedTrackers.push(...consentRes.guardedTrackers);
    unguardedTrackers.push(...consentRes.unguardedTrackers);

    const cookieGpcRes = auditCookiesAndGpcInFile(file.rel, stripped);
    checkedCookies.push(...cookieGpcRes.checkedCookies);
    insecureCookies.push(...cookieGpcRes.insecureCookies);
    for (const loc of cookieGpcRes.gpcLocations) {
      if (gpcLocations.length < 16) gpcLocations.push(loc);
    }
  }

  for (const u of unguardedTrackers) {
    const laterNote = u.laterConsentCueInFile
      ? ' (consent cue appears elsewhere/later in file but does not guard this call)'
      : '';
    findings.push({
      severity: 'FAIL',
      kind: 'tracker-before-consent',
      domain: 'gdpr-ccpa',
      tracker: u.tracker,
      location: u.location,
      laterConsentCueInFile: u.laterConsentCueInFile,
      message: `Unguarded ${u.tracker} initialization at ${u.location} runs before opt-in consent${laterNote}`,
    });
  }

  for (const c of insecureCookies) {
    const hasCriticalFlagIssue =
      c.missingFlags.includes('HttpOnly') ||
      c.missingFlags.includes('Secure') ||
      c.explicitInsecureFlags.length > 0 ||
      c.sameSiteNoneWithoutSecure;
    const issues = [
      ...c.explicitInsecureFlags,
      ...c.missingFlags.map((f) => `missing ${f}`),
    ];
    findings.push({
      severity: hasCriticalFlagIssue ? 'FAIL' : 'WARN',
      kind: hasCriticalFlagIssue ? 'cookie-missing-security-flags' : 'cookie-missing-samesite',
      domain: 'privacy-security',
      cookieName: c.cookieName,
      missingFlags: c.missingFlags,
      location: c.location,
      message: `Session/auth cookie "${c.cookieName}" at ${c.location} has insecure attributes (${issues.join(', ')})`,
    });
  }

  const combinedPolicyText = policyDocs.map((d) => d.text).join('\n');
  const hasCcpaPolicy = CCPA_POLICY_RE.test(combinedPolicyText);
  const totalTrackers = guardedTrackers.length + unguardedTrackers.length;
  const gpcHonored = gpcLocations.length > 0;
  // Require GPC awareness whenever analytics/ad trackers exist OR a CCPA policy surface exists alongside trackers/cookies.
  const gpcRequired = totalTrackers > 0 || (hasCcpaPolicy && checkedCookies.length > 0);

  if (gpcRequired && !gpcHonored) {
    const firstSurface =
      (unguardedTrackers[0] && unguardedTrackers[0].location) ||
      (guardedTrackers[0] && guardedTrackers[0].location) ||
      (checkedCookies[0] && checkedCookies[0].location) ||
      'codebase';
    findings.push({
      severity: 'WARN',
      kind: 'gpc-signal-not-honored',
      domain: 'ccpa-cpra',
      location: firstSurface,
      message: `Analytics/tracking surface (${firstSurface}) does not check Global Privacy Control (navigator.globalPrivacyControl / Sec-GPC) for CCPA/CPRA opt-out compliance`,
    });
  }

  const hasFail = findings.some((f) => f.severity === 'BLOCK' || f.severity === 'FAIL');
  const hasWarn = findings.some((f) => f.severity === 'WARN');

  return {
    gate: hasFail ? 'FAIL' : hasWarn ? 'WARN' : 'PASS',
    guardedTrackers,
    unguardedTrackers,
    checkedCookies,
    insecureCookies,
    gpc: {
      required: gpcRequired,
      honored: gpcHonored,
      locations: gpcLocations,
    },
    findings,
  };
}

// ---------------------------------------------------------------------------
// 3. Numeric Policy-TTL vs. Code Retention Parity
// ---------------------------------------------------------------------------

function inferRetentionScope(text) {
  const lower = String(text || '')
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .replace(/[_-]+/g, ' ')
    .toLowerCase();
  if (/\b(?:audit\s+logs?|access\s+logs?|error\s+logs?|server\s+logs?|log(?:s|ging)?)\b/.test(lower)) {
    return 'logs';
  }
  if (/\b(?:sessions?|session\s+tokens?|refresh\s+tokens?|cookies?)\b/.test(lower)) {
    return 'sessions';
  }
  if (/\b(?:backups?|snapshots?|archives?)\b/.test(lower)) {
    return 'backups';
  }
  if (/\b(?:analytics|telemetry|events?|metrics?)\b/.test(lower)) {
    return 'analytics';
  }
  if (/\b(?:prompts?|chat|messages?|conversations?)\b/.test(lower)) {
    return 'messages';
  }
  if (/\b(?:accounts?|users?|profiles?|inactive\s+accounts?)\b/.test(lower)) {
    return 'account';
  }
  return 'general';
}

function extractPolicyRetentionClaims(policyDocs = []) {
  const claims = [];
  const seen = new Set();

  // Matches: "30 days", "90-day", "1 year", "6 months", "24 hours", "thirty (30) days", "one year"
  const numericDurationRe =
    /\b(?:(?:one|two|three|four|five|six|seven|eight|nine|ten|fourteen|fifteen|thirty|forty(?:-?five)?|sixty|ninety)\s*\(\s*(\d+(?:\.\d+)?)\s*\)|(\d+(?:\.\d+)?)|(one|two|three|four|five|six|seven|eight|nine|ten|fourteen|fifteen|thirty|sixty|ninety))[\s-]+(seconds?|minutes?|hours?|days?|weeks?|months?|years?)\b/gi;

  for (const doc of policyDocs) {
    if (!doc || typeof doc.text !== 'string') continue;
    const lines = doc.text.replace(/\r\n/g, '\n').split('\n');

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (!line.trim()) continue;

      // Split into sentence-like clauses so an exclusion on one sentence doesn't mask a retention
      // claim on another sentence of the same paragraph.
      const clauses = line.split(/(?<=[.!?;])\s+/);
      for (const clause of clauses) {
        if (!POLICY_RETENTION_CONTEXT_RE.test(clause)) continue;
        if (POLICY_NON_RETENTION_EXCLUSION_RE.test(clause)) continue;

        numericDurationRe.lastIndex = 0;
        let match;
        while ((match = numericDurationRe.exec(clause)) !== null) {
          const parenNum = match[1];
          const plainNum = match[2];
          const wordNum = match[3];
          const unit = match[4];

          let value = null;
          if (parenNum !== undefined) value = Number(parenNum);
          else if (plainNum !== undefined) value = Number(plainNum);
          else if (wordNum !== undefined) {
            const key = wordNum.toLowerCase().replace(/[^a-z]/g, '');
            value = Object.prototype.hasOwnProperty.call(WORD_NUMBERS, key) ? WORD_NUMBERS[key] : null;
          }

          if (value === null || !Number.isFinite(value) || value <= 0) continue;
          const days = durationToDays(value, unit);
          if (days === null || days <= 0 || days > 36500) continue;

          // Reject bare calendar years (e.g. "2026") if somehow matched.
          if (value >= 1970 && value <= 2100 && /^years?$/i.test(unit)) continue;

          const scope = inferRetentionScope(clause);
          const dedupeKey = `${doc.rel}:${i + 1}:${days}:${scope}`;
          if (seen.has(dedupeKey)) continue;
          seen.add(dedupeKey);

          claims.push({
            file: scrubString(doc.rel, 128),
            line: i + 1,
            value,
            unit: unit.toLowerCase(),
            days,
            scope,
            rawText: scrubString(clause.trim(), 160),
          });
        }
        numericDurationRe.lastIndex = 0;
      }
    }
  }

  claims.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.days - b.days);
  return claims;
}

function extractCodeRetentionConstants(fileEntries = []) {
  const constants = [];
  const seen = new Set();

  const recordConst = (entry) => {
    const key = `${entry.file}:${entry.line}:${entry.identifier.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    constants.push(entry);
  };

  for (const file of fileEntries) {
    let raw = '';
    if (typeof file.text === 'string') {
      raw = file.text;
    } else {
      try {
        raw = readRegularFileSafe(file.full, {
          maxBytes: MAX_FILE_BYTES,
          encoding: 'utf8',
          label: file.rel,
        });
      } catch {
        continue;
      }
    }

    const ext = file.ext || path.extname(file.rel || '').toLowerCase();
    const stripped = stripCommentsPreserveLines(raw, ext);
    const lines = stripped.split('\n');

    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      const line = rawLine.length > 1024 ? rawLine.slice(0, 1024) : rawLine;
      const trimmed = line.trim();
      if (!trimmed || isRegexDefinitionLine(trimmed)) continue;
      const lineNum = i + 1;
      const contextWindow = lines
        .slice(Math.max(0, i - 1), Math.min(lines.length, i + 2))
        .map((l) => (l.length > 512 ? l.slice(0, 512) : l))
        .join(' ');

      // 1. Named days constant (`retentionDays = 365`, `MAX_AGE_DAYS = 90`, `retention_in_days = 365`)
      const daysMatch = CODE_RETENTION_DAYS_RE.exec(line);
      if (daysMatch) {
        const identifier = daysMatch[1];
        const rawVal = daysMatch[2].trim();
        const evaluated = evaluateSafeNumericExpr(rawVal);
        if (evaluated !== null && (evaluated === Infinity || evaluated > 0)) {
          recordConst({
            file: scrubString(file.rel, 128),
            line: lineNum,
            identifier: scrubString(identifier, 64),
            days: evaluated === Infinity ? Infinity : roundDays(evaluated),
            unit: 'days',
            scope: inferRetentionScope(identifier),
          });
          continue;
        }
      }

      // 2. Named seconds constant (`expireAfterSeconds: 31536000`, `ttlSeconds = 365 * 86400`)
      const secMatch = CODE_RETENTION_SECONDS_RE.exec(line);
      if (secMatch) {
        const identifier = secMatch[1];
        const rawVal = secMatch[2].trim();
        const evaluated = evaluateSafeNumericExpr(rawVal);
        if (evaluated !== null && (evaluated === Infinity || evaluated > 0)) {
          recordConst({
            file: scrubString(file.rel, 128),
            line: lineNum,
            identifier: scrubString(identifier, 64),
            days: evaluated === Infinity ? Infinity : durationToDays(evaluated, 'seconds'),
            unit: 'seconds',
            scope: inferRetentionScope(identifier),
          });
          continue;
        }
      }

      // 3. Named milliseconds constant (`retentionMs = 365 * 24 * 60 * 60 * 1000`)
      const msMatch = CODE_RETENTION_MS_RE.exec(line);
      if (msMatch) {
        const identifier = msMatch[1];
        const rawVal = msMatch[2].trim();
        const evaluated = evaluateSafeNumericExpr(rawVal);
        if (evaluated !== null && (evaluated === Infinity || evaluated > 0)) {
          recordConst({
            file: scrubString(file.rel, 128),
            line: lineNum,
            identifier: scrubString(identifier, 64),
            days: evaluated === Infinity ? Infinity : roundDays(evaluated / 86400000),
            unit: 'ms',
            scope: inferRetentionScope(identifier),
          });
          continue;
        }
      }

      // 4. Named hours / weeks / months / years constant (`retentionMonths = 24`, `RETENTION_YEARS = 5`)
      const otherMatch = CODE_RETENTION_OTHER_UNIT_RE.exec(line);
      if (otherMatch) {
        const identifier = otherMatch[1];
        const unit = otherMatch[2];
        const rawVal = otherMatch[3].trim();
        const evaluated = evaluateSafeNumericExpr(rawVal);
        if (evaluated !== null && (evaluated === Infinity || evaluated > 0)) {
          recordConst({
            file: scrubString(file.rel, 128),
            line: lineNum,
            identifier: scrubString(identifier, 64),
            days: evaluated === Infinity ? Infinity : durationToDays(evaluated, unit),
            unit: unit.toLowerCase(),
            scope: inferRetentionScope(identifier),
          });
          continue;
        }
      }

      // 5. Schema/ORM string duration (`expires: '365d'`, `retentionPeriod: '12 months'`)
      const schemaMatch = SCHEMA_EXPIRES_DURATION_RE.exec(line);
      if (schemaMatch) {
        const days = durationToDays(Number(schemaMatch[1]), schemaMatch[2]);
        if (days !== null && days > 0) {
          recordConst({
            file: scrubString(file.rel, 128),
            line: lineNum,
            identifier: 'schema-ttl',
            days,
            unit: schemaMatch[2].toLowerCase(),
            scope: inferRetentionScope(contextWindow),
          });
          continue;
        }
      }

      // 6. SQL / Warehouse TTL INTERVAL directives (`DELETE FROM ... INTERVAL '365 days'`)
      const sqlMatch = SQL_TTL_INTERVAL_RE.exec(line);
      if (sqlMatch && SQL_TTL_CONTEXT_RE.test(contextWindow)) {
        const days = durationToDays(Number(sqlMatch[1]), sqlMatch[2]);
        if (days !== null && days > 0) {
          recordConst({
            file: scrubString(file.rel, 128),
            line: lineNum,
            identifier: 'sql-interval-ttl',
            days,
            unit: sqlMatch[2].toLowerCase(),
            scope: inferRetentionScope(contextWindow),
          });
        }
      }
    }
  }

  constants.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.identifier.localeCompare(b.identifier));
  return constants;
}

function selectApplicablePolicyClaim(codeConst, policyClaims) {
  if (!Array.isArray(policyClaims) || policyClaims.length === 0) return null;

  // Prefer exact scope match (e.g. `logs` vs `logs`); take the maximum disclosed window for that scope
  // so we never false-flag when a policy lists multiple sub-tiers within the same scope.
  if (codeConst.scope && codeConst.scope !== 'general') {
    const scopeMatches = policyClaims.filter((c) => c.scope === codeConst.scope);
    if (scopeMatches.length > 0) {
      return scopeMatches.reduce((max, c) => (c.days > max.days ? c : max), scopeMatches[0]);
    }
  }

  const generalClaims = policyClaims.filter((c) => c.scope === 'general');
  const pool = generalClaims.length > 0 ? generalClaims : policyClaims;
  return pool.reduce((max, c) => (c.days > max.days ? c : max), pool[0]);
}

function auditRetentionParity(rootOrOpts = {}, preCollected = null, preReadPolicyDocs = null) {
  const opts = typeof rootOrOpts === 'string' ? { root: rootOrOpts } : (isPlainObject(rootOrOpts) ? rootOrOpts : {});
  const absRoot = path.resolve(opts.root || process.cwd());
  const collected = preCollected || collectPrivacyAuditFiles(absRoot, opts);
  const policyDocs = preReadPolicyDocs || readPolicyDocEntries(collected.policyDocs);

  const policyClaims = extractPolicyRetentionClaims(policyDocs);
  const codeFiles = [...collected.sourceFiles, ...collected.schemaFiles];
  const codeConstants = extractCodeRetentionConstants(codeFiles);

  const contradictions = [];
  const findings = [];
  let missingCodeTtl = false;

  if (policyClaims.length > 0) {
    if (codeConstants.length === 0 && codeFiles.length > 0) {
      missingCodeTtl = true;
      const minDays = Math.min(...policyClaims.map((c) => c.days));
      const maxDays = Math.max(...policyClaims.map((c) => c.days));
      const rangeLabel = minDays === maxDays ? `${minDays}d` : `${minDays}d-${maxDays}d`;
      const first = policyClaims[0];
      findings.push({
        severity: 'WARN',
        kind: 'retention-ttl-missing-for-policy',
        domain: 'gdpr-ccpa',
        location: `${first.file}:${first.line}`,
        policyDays: maxDays,
        message: `Privacy policy (${first.file}:${first.line}) states bounded data retention (${rangeLabel}), but no code/schema TTL retention constant was found`,
      });
    } else {
      for (const codeConst of codeConstants) {
        const policyClaim = selectApplicablePolicyClaim(codeConst, policyClaims);
        if (!policyClaim) continue;

        if (codeConst.days === Infinity) {
          const item = {
            kind: 'indefinite',
            identifier: codeConst.identifier,
            location: `${codeConst.file}:${codeConst.line}`,
            codeDays: 'indefinite',
            policyDays: policyClaim.days,
            policyLocation: `${policyClaim.file}:${policyClaim.line}`,
            scope: codeConst.scope,
          };
          contradictions.push(item);
          findings.push({
            severity: 'FAIL',
            kind: 'retention-ttl-indefinite-contradiction',
            domain: 'gdpr-ccpa',
            identifier: codeConst.identifier,
            location: item.location,
            policyDays: policyClaim.days,
            policyLocation: item.policyLocation,
            message: `Code retention ${codeConst.identifier} at ${item.location} sets indefinite retention, contradicting ${policyClaim.days}d Privacy Policy claim (${item.policyLocation})`,
          });
        } else if (codeConst.days > policyClaim.days) {
          const item = {
            kind: 'exceeds-policy',
            identifier: codeConst.identifier,
            location: `${codeConst.file}:${codeConst.line}`,
            codeDays: codeConst.days,
            policyDays: policyClaim.days,
            policyLocation: `${policyClaim.file}:${policyClaim.line}`,
            scope: codeConst.scope,
          };
          contradictions.push(item);
          findings.push({
            severity: 'FAIL',
            kind: 'retention-ttl-exceeds-policy',
            domain: 'gdpr-ccpa',
            identifier: codeConst.identifier,
            location: item.location,
            codeDays: codeConst.days,
            policyDays: policyClaim.days,
            policyLocation: item.policyLocation,
            message: `Code retention ${codeConst.identifier}=${codeConst.days}d at ${item.location} exceeds Privacy Policy retention window of ${policyClaim.days}d (${item.policyLocation})`,
          });
        }
      }
    }
  }

  const hasFail = findings.some((f) => f.severity === 'BLOCK' || f.severity === 'FAIL');
  const hasWarn = findings.some((f) => f.severity === 'WARN');

  return {
    gate: hasFail ? 'FAIL' : hasWarn ? 'WARN' : 'PASS',
    policyClaims,
    codeConstants,
    contradictions,
    missingCodeTtl,
    findings,
  };
}

// ---------------------------------------------------------------------------
// 4. Unified Audit Entrypoint, Artifact Offloading & <= 8 KiB Budgeting
// ---------------------------------------------------------------------------

function writeAuditArtifact(absRoot, report, options = {}) {
  const explicitOut = typeof options.outPath === 'string' && options.outPath.trim()
    ? options.outPath.trim()
    : null;
  if (!explicitOut && !options.saveArtifact) return null;

  let targetPath;
  if (explicitOut) {
    if (CONTROL_CHAR_RE.test(explicitOut)) {
      throw makeSafeError('INVALID_PATH', 'Refusing control characters in privacy audit output path');
    }
    targetPath = path.isAbsolute(explicitOut) ? path.resolve(explicitOut) : path.resolve(absRoot, explicitOut);
  } else {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    targetPath = path.join(absRoot, '.local', 'redline-audit', `privacy-controls-${stamp}.json`);
  }

  assertNoSymlinkAncestors(path.dirname(targetPath), 'privacy audit output directory');
  const existing = assertRealOrMissingNoSymlink(targetPath, 'privacy audit output file');
  if (existing && existing.isDirectory()) {
    throw makeSafeError('EISDIR', 'Privacy audit output path points to an existing directory');
  }

  const scrubbed = scrubValue(report);
  scrubbed.framing = REQUIRED_FRAMING;

  atomicWriteFileSafe(targetPath, JSON.stringify(scrubbed, null, 2) + '\n', {
    encoding: 'utf8',
    mode: 0o600,
    dirMode: 0o700,
    label: 'privacy controls audit artifact',
  });

  return formatSafeReportedPath(absRoot, targetPath);
}

function worstGate(...gates) {
  if (gates.includes('FAIL')) return 'FAIL';
  if (gates.includes('WARN')) return 'WARN';
  return 'PASS';
}

function auditPrivacyControls(options = {}) {
  const opts = typeof options === 'string' ? { root: options } : (isPlainObject(options) ? options : {});
  const absRoot = path.resolve(opts.root || process.cwd());
  const rootStat = assertRealOrMissingNoSymlink(absRoot, 'scan root');
  if (!rootStat || !rootStat.isDirectory()) {
    throw makeSafeError('INVALID_ROOT', 'Scan root does not exist or is not a directory');
  }

  const collected = collectPrivacyAuditFiles(absRoot, opts);
  const policyDocs = readPolicyDocEntries(collected.policyDocs);

  const applePrivacyManifest = auditPrivacyManifest(opts, collected);
  const consentAndCookies = auditConsentAndCookies(opts, collected, policyDocs);
  const retentionParity = auditRetentionParity(opts, collected, policyDocs);

  const findings = [
    ...applePrivacyManifest.findings,
    ...consentAndCookies.findings,
    ...retentionParity.findings,
  ];

  findings.sort((a, b) =>
    (SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]) ||
    String(a.kind || '').localeCompare(String(b.kind || '')) ||
    String(a.location || '').localeCompare(String(b.location || ''))
  );

  const blockCount = findings.filter((f) => f.severity === 'BLOCK').length;
  const failCount = findings.filter((f) => f.severity === 'FAIL').length;
  const warnCount = findings.filter((f) => f.severity === 'WARN').length;

  // Map sub-audits cleanly to RedLine's Gate 1 (Policy-Matches-Code) and Gate 3 (Regulatory-Ready)
  const policyGate = worstGate(
    retentionParity.gate,
    applePrivacyManifest.trackingContradictions.length > 0 ? 'FAIL' : 'PASS'
  );
  const regulatoryGate = worstGate(
    applePrivacyManifest.gate,
    consentAndCookies.gate,
    retentionParity.gate
  );
  const overallGate = worstGate(policyGate, regulatoryGate);

  const report = {
    ok: true,
    framing: REQUIRED_FRAMING,
    gate: overallGate,
    gates: {
      policyMatchesCode: policyGate,
      regulatoryReady: regulatoryGate,
    },
    summary: {
      filesScanned: collected.sourceFiles.length + collected.schemaFiles.length,
      policyDocsFound: policyDocs.length,
      privacyManifestsFound: applePrivacyManifest.manifests.length,
      appleApplicable: applePrivacyManifest.applicable,
      undeclaredAppleApis: applePrivacyManifest.undeclaredApis.length,
      appleTrackingContradictions: applePrivacyManifest.trackingContradictions.length,
      guardedTrackers: consentAndCookies.guardedTrackers.length,
      unguardedTrackers: consentAndCookies.unguardedTrackers.length,
      insecureCookies: consentAndCookies.insecureCookies.length,
      gpcRequired: consentAndCookies.gpc.required,
      gpcHonored: consentAndCookies.gpc.honored,
      policyRetentionClaims: retentionParity.policyClaims.length,
      codeRetentionConstants: retentionParity.codeConstants.length,
      retentionContradictions: retentionParity.contradictions.length,
      blockCount,
      failCount,
      warnCount,
      walkTruncated: collected.walkTruncated,
    },
    applePrivacyManifest: {
      applicable: applePrivacyManifest.applicable,
      gate: applePrivacyManifest.gate,
      manifests: applePrivacyManifest.manifests,
      detectedApis: applePrivacyManifest.detectedApis,
      detectedTrackingSdks: applePrivacyManifest.detectedTrackingSdks,
      undeclaredApis: applePrivacyManifest.undeclaredApis,
      invalidReasonCodes: applePrivacyManifest.invalidReasonCodes,
      trackingContradictions: applePrivacyManifest.trackingContradictions,
    },
    consentAndCookies: {
      gate: consentAndCookies.gate,
      guardedTrackers: consentAndCookies.guardedTrackers,
      unguardedTrackers: consentAndCookies.unguardedTrackers,
      insecureCookies: consentAndCookies.insecureCookies,
      gpc: consentAndCookies.gpc,
    },
    retentionParity: {
      gate: retentionParity.gate,
      policyClaims: retentionParity.policyClaims,
      codeConstants: retentionParity.codeConstants,
      contradictions: retentionParity.contradictions,
      missingCodeTtl: retentionParity.missingCodeTtl,
    },
    findings,
    artifactPath: null,
    truncated: false,
  };

  report.artifactPath = writeAuditArtifact(absRoot, report, {
    outPath: opts.outPath,
    saveArtifact: opts.saveArtifact,
  });

  return report;
}

function formatCompactPrivacyReport(report, maxBytes = MAX_OUTPUT_BYTES) {
  const budget = Math.max(512, Number(maxBytes) || MAX_OUTPUT_BYTES);
  const scrubbed = scrubValue(report);
  scrubbed.framing = REQUIRED_FRAMING;

  let json = JSON.stringify(scrubbed);
  if (Buffer.byteLength(json, 'utf8') <= budget) {
    return { payload: scrubbed, json, bytes: Buffer.byteLength(json, 'utf8') };
  }

  const tryFit = (obj) => {
    const s = JSON.stringify(obj);
    const b = Buffer.byteLength(s, 'utf8');
    return b <= budget ? { payload: obj, json: s, bytes: b } : null;
  };

  const base = {
    ...scrubbed,
    truncated: true,
    applePrivacyManifest: isPlainObject(scrubbed.applePrivacyManifest)
      ? { ...scrubbed.applePrivacyManifest }
      : {},
    consentAndCookies: isPlainObject(scrubbed.consentAndCookies)
      ? { ...scrubbed.consentAndCookies }
      : {},
    retentionParity: isPlainObject(scrubbed.retentionParity)
      ? { ...scrubbed.retentionParity }
      : {},
    findings: Array.isArray(scrubbed.findings) ? [...scrubbed.findings] : [],
  };

  const trimNestedArray = (obj, containerKey, fieldKey) => {
    const container = containerKey ? obj[containerKey] : obj;
    const arr = container && Array.isArray(container[fieldKey]) ? container[fieldKey] : [];
    let lo = 0;
    let hi = arr.length;
    let best = null;
    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2);
      const next = containerKey
        ? { ...obj, [containerKey]: { ...container, [fieldKey]: arr.slice(0, mid) }, truncated: true }
        : { ...obj, [fieldKey]: arr.slice(0, mid), truncated: true };
      const fitted = tryFit(next);
      if (fitted) {
        best = fitted;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    return best;
  };

  // Progressive trimming: passing/informational arrays first, preserving BLOCK/FAIL findings longest.
  const trimPlan = [
    ['consentAndCookies', 'guardedTrackers'],
    ['applePrivacyManifest', 'detectedApis'],
    ['applePrivacyManifest', 'detectedTrackingSdks'],
    ['applePrivacyManifest', 'manifests'],
    ['retentionParity', 'codeConstants'],
    ['retentionParity', 'policyClaims'],
    ['applePrivacyManifest', 'invalidReasonCodes'],
    ['consentAndCookies', 'insecureCookies'],
    ['consentAndCookies', 'unguardedTrackers'],
    ['retentionParity', 'contradictions'],
    ['applePrivacyManifest', 'undeclaredApis'],
    ['applePrivacyManifest', 'trackingContradictions'],
    [null, 'findings'],
  ];

  for (const [containerKey, fieldKey] of trimPlan) {
    const fitted = trimNestedArray(base, containerKey, fieldKey);
    if (fitted) return fitted;
    if (containerKey && isPlainObject(base[containerKey])) {
      base[containerKey][fieldKey] = [];
    } else if (!containerKey) {
      base[fieldKey] = [];
    }
  }

  const isFailure = scrubbed.ok === false;
  const minimal = {
    ok: !isFailure,
    framing: REQUIRED_FRAMING,
    gate: clampUtf8(String(scrubbed.gate || (isFailure ? 'FAIL' : 'WARN')), 16),
    ...(isFailure && typeof scrubbed.errorCode === 'string'
      ? { errorCode: clampUtf8(scrubbed.errorCode, 40) }
      : {}),
    ...(isFailure && typeof scrubbed.error === 'string'
      ? { error: clampUtf8(scrubbed.error, 120) }
      : {}),
    summary: isPlainObject(scrubbed.summary) ? scrubbed.summary : {},
    artifactPath: typeof scrubbed.artifactPath === 'string' ? clampUtf8(scrubbed.artifactPath, 96) : null,
    truncated: true,
  };
  const minJson = JSON.stringify(minimal);
  if (Buffer.byteLength(minJson, 'utf8') <= budget) {
    return { payload: minimal, json: minJson, bytes: Buffer.byteLength(minJson, 'utf8') };
  }

  const bare = {
    ok: !isFailure,
    framing: REQUIRED_FRAMING,
    gate: minimal.gate,
    ...(isFailure && minimal.errorCode ? { errorCode: minimal.errorCode } : {}),
    truncated: true,
  };
  const bareJson = JSON.stringify(bare);
  return { payload: bare, json: bareJson, bytes: Buffer.byteLength(bareJson, 'utf8') };
}

function buildToonPrivacyPayload(report) {
  const scrubbed = scrubValue(report || {});
  scrubbed.framing = REQUIRED_FRAMING;
  const out = { ...scrubbed };

  if (isPlainObject(scrubbed.consentAndCookies)) {
    out.consentAndCookies = {
      ...scrubbed.consentAndCookies,
      insecureCookies: Array.isArray(scrubbed.consentAndCookies.insecureCookies)
        ? scrubbed.consentAndCookies.insecureCookies.map((c) => ({
            cookieName: String((c && c.cookieName) || ''),
            location: String((c && c.location) || ''),
            missingFlags: Array.isArray(c && c.missingFlags) ? c.missingFlags.join('|') : '',
            explicitInsecureFlags: Array.isArray(c && c.explicitInsecureFlags) ? c.explicitInsecureFlags.join('|') : '',
            sameSiteNoneWithoutSecure: Boolean(c && c.sameSiteNoneWithoutSecure),
          }))
        : [],
    };
  }
  if (Array.isArray(scrubbed.findings)) {
    out.findings = scrubbed.findings.map((f) => ({
      severity: String((f && f.severity) || 'WARN'),
      kind: String((f && f.kind) || ''),
      domain: String((f && f.domain) || ''),
      location: String((f && f.location) || ''),
      message: String((f && f.message) || ''),
    }));
  }
  return out;
}

function formatToonPrivacyReport(report, maxBytes = MAX_OUTPUT_BYTES - 1) {
  const budget = Math.max(64, Number(maxBytes) || (MAX_OUTPUT_BYTES - 1));
  const payload = buildToonPrivacyPayload(report);
  const toon = capToonPayload(payload, budget);
  return { payload, toon, bytes: Buffer.byteLength(toon, 'utf8') };
}

// ---------------------------------------------------------------------------
// CLI Entrypoint
// ---------------------------------------------------------------------------

function requireFlagValue(argv, index, flagName) {
  const next = argv[index + 1];
  if (next === undefined || next === '' || next.startsWith('-')) {
    throw makeSafeError('CLI_INVALID_ARGS', `Missing value for ${flagName}`);
  }
  return next;
}

function parseCliArgs(argv = []) {
  const opts = {
    root: process.cwd(),
    includeTests: false,
    outPath: null,
    saveArtifact: false,
    json: false,
    format: null,
    help: false,
  };

  let explicitFormat = null;
  let sawJsonFlag = false;
  let sawToonFlag = false;

  const setFormat = (rawVal) => {
    let fmt;
    try {
      fmt = parseOutputFormatFlag(rawVal);
    } catch {
      throw makeSafeError(
        'CLI_INVALID_ARGS',
        `Invalid --format "${scrubString(String(rawVal || ''), 32)}". Expected: json, toon`
      );
    }
    if (
      (explicitFormat && explicitFormat !== fmt) ||
      (sawJsonFlag && fmt !== 'json') ||
      (sawToonFlag && fmt !== 'toon')
    ) {
      throw makeSafeError('CLI_INVALID_ARGS', 'Conflicting output format flags: cannot mix json and toon');
    }
    explicitFormat = fmt;
    opts.format = fmt;
    opts.json = fmt === 'json';
  };

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '-h' || a === '--help') {
      opts.help = true;
    } else if (a === '--json') {
      if (sawToonFlag || (explicitFormat && explicitFormat !== 'json')) {
        throw makeSafeError('CLI_INVALID_ARGS', 'Conflicting output format flags: cannot combine --json with --toon or --format toon');
      }
      sawJsonFlag = true;
      opts.format = 'json';
      opts.json = true;
    } else if (a === '--toon') {
      if (sawJsonFlag || (explicitFormat && explicitFormat !== 'toon')) {
        throw makeSafeError('CLI_INVALID_ARGS', 'Conflicting output format flags: cannot combine --toon with --json or --format json');
      }
      sawToonFlag = true;
      opts.format = 'toon';
      opts.json = false;
    } else if (a === '--format') {
      setFormat(requireFlagValue(argv, i, '--format'));
      i += 1;
    } else if (a.startsWith('--format=')) {
      setFormat(a.slice('--format='.length));
    } else if (a === '--include-tests') {
      opts.includeTests = true;
    } else if (a === '--save-artifact') {
      opts.saveArtifact = true;
    } else if (a === '--root') {
      opts.root = requireFlagValue(argv, i, '--root');
      i += 1;
    } else if (a.startsWith('--root=')) {
      const val = a.slice('--root='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --root');
      opts.root = val;
    } else if (a === '--out') {
      opts.outPath = requireFlagValue(argv, i, '--out');
      i += 1;
    } else if (a.startsWith('--out=')) {
      const val = a.slice('--out='.length).trim();
      if (!val) throw makeSafeError('CLI_INVALID_ARGS', 'Missing value for --out');
      opts.outPath = val;
    } else {
      throw makeSafeError('CLI_INVALID_ARGS', `Unknown option: ${scrubString(a, 64)}`);
    }
  }

  return opts;
}

function printUsage() {
  console.log([
    'RedLine Privacy Controls & Manifest Parity Engine',
    `Framing: ${REQUIRED_FRAMING} (pre-flight risk readiness only — not formal legal counsel).`,
    '',
    'Usage: node engine/privacy-controls.js [options]',
    '',
    'Options:',
    '  --root <dir>         Target repository root (default: cwd)',
    '  --include-tests      Include test/fixture directories in scan',
    '  --save-artifact      Write full JSON report to .local/redline-audit/',
    '  --out <path>         Write full JSON report to an explicit path (symlink-safe)',
    '  --json               Emit compact JSON strictly capped <= 8 KiB',
    '  --format <json|toon> Emit structured stdout receipt (json or TOON, strictly capped <= 8 KiB)',
    '  --toon               Shorthand for --format toon',
    '  -h, --help           Show this help text',
  ].join('\n'));
}

function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    console.error(`[redline-privacy-controls] ${err.message}`);
    process.exit(2);
  }

  if (opts.help) {
    printUsage();
    process.exit(0);
  }

  const cliMaxBytes = (opts.format === 'json' || opts.format === 'toon') ? MAX_OUTPUT_BYTES - 1 : MAX_OUTPUT_BYTES;

  try {
    const report = auditPrivacyControls({
      root: opts.root,
      includeTests: opts.includeTests,
      outPath: opts.outPath,
      saveArtifact: opts.saveArtifact,
    });

    if (opts.format === 'toon') {
      const toonOut = formatToonPrivacyReport(report, cliMaxBytes);
      console.log(toonOut.toon);
    } else if (opts.json || opts.format === 'json') {
      const compact = formatCompactPrivacyReport(report, cliMaxBytes);
      console.log(compact.json);
    } else {
      const s = report.summary;
      const lines = [
        `RedLine Privacy Controls [${report.gate}] files=${s.filesScanned} policies=${s.policyDocsFound} ` +
          `apple(manifests=${s.privacyManifestsFound} undeclaredApis=${s.undeclaredAppleApis} trackContradictions=${s.appleTrackingContradictions}) ` +
          `consent(guarded=${s.guardedTrackers} unguarded=${s.unguardedTrackers} insecureCookies=${s.insecureCookies} gpc=${s.gpcHonored ? 'yes' : (s.gpcRequired ? 'missing' : 'n/a')}) ` +
          `retention(claims=${s.policyRetentionClaims} consts=${s.codeRetentionConstants} contradictions=${s.retentionContradictions})`,
        `Framing: ${REQUIRED_FRAMING}`,
      ];
      for (const f of report.findings.slice(0, 12)) {
        lines.push(scrubString(`  [${f.severity}] ${f.kind}: ${f.message}`, 240));
      }
      console.log(clampUtf8(lines.join('\n'), MAX_OUTPUT_BYTES - 1));
    }
  } catch (err) {
    const code = (err && err.code) || 'PRIVACY_CONTROLS_ERROR';
    const cleanMsg = scrubString((err && err.message) || String(err), 200);
    const errPayload = {
      ok: false,
      framing: REQUIRED_FRAMING,
      gate: 'FAIL',
      errorCode: code,
      error: cleanMsg,
    };
    if (opts.format === 'toon') {
      const errOut = formatToonPrivacyReport(errPayload, cliMaxBytes);
      console.log(errOut.toon);
    } else if (opts.json || opts.format === 'json') {
      const errOut = formatCompactPrivacyReport(errPayload, cliMaxBytes);
      console.log(errOut.json);
    } else {
      console.error(`[redline-privacy-controls] ${code}: ${cleanMsg}`);
    }
    process.exit(1);
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  MAX_OUTPUT_BYTES,
  MAX_SCAN_FILES,
  MAX_FILE_BYTES,
  MAX_POLICY_BYTES,
  MAX_PLIST_BYTES,
  APPLE_REQUIRED_REASON_APIS,
  durationToDays,
  evaluateSafeNumericExpr,
  stripCommentsPreserveLines,
  parseXmlPlist,
  parsePrivacyManifest,
  auditPrivacyManifest,
  auditConsentOrderInFile,
  auditCookiesAndGpcInFile,
  auditConsentAndCookies,
  extractPolicyRetentionClaims,
  extractCodeRetentionConstants,
  auditRetentionParity,
  auditPrivacyControls,
  formatCompactPrivacyReport,
  buildToonPrivacyPayload,
  formatToonPrivacyReport,
  parseCliArgs,
};
