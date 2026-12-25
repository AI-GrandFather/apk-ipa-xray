// Mobile SDK fingerprint database (71 real iOS & Android SDKs).

/**
 * @typedef {object} SdkSignature
 * @property {string} id
 * @property {string} name
 * @property {string} category
 * @property {boolean} [applePrivacyRequired]
 * @property {RegExp[]} [paths]
 * @property {RegExp[]} [dylibs]
 * @property {RegExp[]} [manifest]
 * @property {string[]} [plistKeys]
 */

/** @type {SdkSignature[]} */
export const SDK_DATABASE = [
  // --- Ads & Mediation ---
  {
    id: "admob",
    name: "Google AdMob (GMA)",
    category: "Ads & Mediation",
    applePrivacyRequired: true,
    paths: [/GoogleMobileAds/i, /com\/google\/android\/gms\/ads/i, /GADApplication/i],
    dylibs: [/GoogleMobileAds/i],
    manifest: [/com\.google\.android\.gms\.ads/i],
    plistKeys: ["GADApplicationIdentifier"],
  },
  {
    id: "applovin",
    name: "AppLovin MAX",
    category: "Ads & Mediation",
    applePrivacyRequired: true,
    paths: [/AppLovinSDK/i, /com\/applovin\//i],
    dylibs: [/AppLovinSDK/i],
    manifest: [/com\.applovin\./i, /applovin\.sdk\.key/i],
    plistKeys: ["AppLovinSdkKey"],
  },
  {
    id: "ironsource",
    name: "ironSource / Unity LevelPlay",
    category: "Ads & Mediation",
    applePrivacyRequired: true,
    paths: [/IronSource/i, /com\/ironsource\//i],
    dylibs: [/IronSource/i],
    manifest: [/com\.ironsource\./i],
  },
  {
    id: "unity-ads",
    name: "Unity Ads",
    category: "Ads & Mediation",
    applePrivacyRequired: true,
    paths: [/UnityAds/i, /com\/unity3d\/ads/i],
    dylibs: [/UnityAds/i],
    manifest: [/com\.unity3d\.services\.ads/i],
  },
  {
    id: "vungle",
    name: "Liftoff / Vungle",
    category: "Ads & Mediation",
    applePrivacyRequired: true,
    paths: [/VungleAdsSDK/i, /VungleSDK/i, /com\/vungle\//i],
    dylibs: [/Vungle/i],
    manifest: [/com\.vungle\./i],
  },
  {
    id: "chartboost",
    name: "Chartboost",
    category: "Ads & Mediation",
    paths: [/ChartboostSDK/i, /com\/chartboost\//i],
    dylibs: [/Chartboost/i],
    manifest: [/com\.chartboost\./i],
  },
  {
    id: "meta-audience-network",
    name: "Meta Audience Network",
    category: "Ads & Mediation",
    applePrivacyRequired: true,
    paths: [/FBAudienceNetwork/i, /com\/facebook\/ads/i],
    dylibs: [/FBAudienceNetwork/i],
    manifest: [/com\.facebook\.ads\./i],
  },
  {
    id: "pangle",
    name: "Pangle (TikTok Ads)",
    category: "Ads & Mediation",
    paths: [/PAGAdSDK/i, /BUAdSDK/i, /com\/bytedance\/sdk\/openadsdk/i],
    dylibs: [/PAGAdSDK/i],
    manifest: [/com\.bytedance\.sdk\.openadsdk/i],
  },
  {
    id: "mintegral",
    name: "Mintegral",
    category: "Ads & Mediation",
    paths: [/MTGSDK/i, /com\/mbridge\/msdk/i],
    dylibs: [/MTGSDK/i],
    manifest: [/com\.mbridge\.msdk/i],
  },
  {
    id: "inmobi",
    name: "InMobi",
    category: "Ads & Mediation",
    paths: [/InMobiSDK/i, /com\/inmobi\//i],
    dylibs: [/InMobiSDK/i],
    manifest: [/com\.inmobi\./i],
  },
  {
    id: "fyber",
    name: "DT Exchange / Fyber",
    category: "Ads & Mediation",
    paths: [/IASDKCore/i, /Fyber/i, /com\/fyber\//i],
    dylibs: [/IASDKCore/i],
    manifest: [/com\.fyber\./i],
  },
  {
    id: "tapjoy",
    name: "Tapjoy",
    category: "Ads & Mediation",
    paths: [/Tapjoy/i, /com\/tapjoy\//i],
    dylibs: [/Tapjoy/i],
    manifest: [/com\.tapjoy\./i],
  },
  {
    id: "amazon-aps",
    name: "Amazon Publisher Services (APS)",
    category: "Ads & Mediation",
    paths: [/DTBiOSSDK/i, /com\/amazon\/device\/ads/i],
    dylibs: [/DTBiOSSDK/i],
    manifest: [/com\.amazon\.device\.ads/i],
  },

  // --- Analytics & Product ---
  {
    id: "firebase-analytics",
    name: "Firebase Analytics",
    category: "Analytics",
    applePrivacyRequired: true,
    paths: [/FirebaseAnalytics/i, /GoogleService-Info\.plist$/i, /com\/google\/firebase\/analytics/i],
    dylibs: [/FirebaseAnalytics/i, /GoogleAppMeasurement/i],
    manifest: [/com\.google\.firebase\.analytics/i, /com\.google\.android\.gms\.measurement/i],
  },
  {
    id: "mixpanel",
    name: "Mixpanel",
    category: "Analytics",
    paths: [/Mixpanel/i, /com\/mixpanel\//i],
    dylibs: [/Mixpanel/i],
    manifest: [/com\.mixpanel\./i],
  },
  {
    id: "amplitude",
    name: "Amplitude",
    category: "Analytics",
    paths: [/Amplitude/i, /com\/amplitude\//i],
    dylibs: [/Amplitude/i],
    manifest: [/com\.amplitude\./i],
  },
  {
    id: "segment",
    name: "Twilio Segment",
    category: "Analytics",
    paths: [/Segment\.framework/i, /Analytics\.framework/i, /com\/segment\/analytics/i],
    dylibs: [/Segment/i],
    manifest: [/com\.segment\.analytics/i],
  },
  {
    id: "posthog",
    name: "PostHog",
    category: "Analytics",
    paths: [/PostHog/i, /com\/posthog\//i],
    dylibs: [/PostHog/i],
    manifest: [/com\.posthog\./i],
  },
  {
    id: "heap",
    name: "Heap Analytics",
    category: "Analytics",
    paths: [/Heap\.framework/i, /com\/heapanalytics\//i],
    dylibs: [/Heap/i],
    manifest: [/com\.heapanalytics\./i],
  },
  {
    id: "flurry",
    name: "Flurry Analytics",
    category: "Analytics",
    paths: [/Flurry/i, /com\/flurry\//i],
    dylibs: [/Flurry/i],
    manifest: [/com\.flurry\./i],
  },
  {
    id: "clevertap",
    name: "CleverTap",
    category: "Analytics",
    paths: [/CleverTapSDK/i, /com\/clevertap\//i],
    dylibs: [/CleverTapSDK/i],
    manifest: [/com\.clevertap\./i],
  },
  {
    id: "telemetrydeck",
    name: "TelemetryDeck",
    category: "Analytics",
    paths: [/TelemetryDeck/i, /TelemetryClient/i],
    dylibs: [/TelemetryDeck/i],
  },

  // --- Attribution & Deep Linking ---
  {
    id: "appsflyer",
    name: "AppsFlyer",
    category: "Attribution",
    applePrivacyRequired: true,
    paths: [/AppsFlyerLib/i, /com\/appsflyer\//i],
    dylibs: [/AppsFlyerLib/i],
    manifest: [/com\.appsflyer\./i],
  },
  {
    id: "adjust",
    name: "Adjust",
    category: "Attribution",
    applePrivacyRequired: true,
    paths: [/AdjustSdk/i, /Adjust\.framework/i, /com\/adjust\/sdk/i],
    dylibs: [/AdjustSdk/i],
    manifest: [/com\.adjust\.sdk/i],
  },
  {
    id: "branch",
    name: "Branch.io",
    category: "Attribution",
    applePrivacyRequired: true,
    paths: [/BranchSDK/i, /Branch\.framework/i, /io\/branch\//i],
    dylibs: [/Branch/i],
    manifest: [/io\.branch\./i],
    plistKeys: ["branch_key"],
  },
  {
    id: "singular",
    name: "Singular",
    category: "Attribution",
    paths: [/Singular\.framework/i, /com\/singular\/sdk/i],
    dylibs: [/Singular/i],
    manifest: [/com\.singular\.sdk/i],
  },
  {
    id: "tenjin",
    name: "Tenjin",
    category: "Attribution",
    paths: [/TenjinSDK/i, /com\/tenjin\//i],
    dylibs: [/TenjinSDK/i],
    manifest: [/com\.tenjin\./i],
  },

  // --- Crash Reporting & APM ---
  {
    id: "sentry",
    name: "Sentry",
    category: "Crash & APM",
    applePrivacyRequired: true,
    paths: [/Sentry\.framework/i, /io\/sentry\//i, /io\.sentry\./i],
    dylibs: [/Sentry/i],
    manifest: [/io\.sentry\./i],
  },
  {
    id: "crashlytics",
    name: "Firebase Crashlytics",
    category: "Crash & APM",
    applePrivacyRequired: true,
    paths: [/FirebaseCrashlytics/i, /com\/google\/firebase\/crashlytics/i],
    dylibs: [/FirebaseCrashlytics/i],
    manifest: [/com\.google\.firebase\.crashlytics/i],
  },
  {
    id: "bugsnag",
    name: "Bugsnag",
    category: "Crash & APM",
    applePrivacyRequired: true,
    paths: [/Bugsnag/i, /com\/bugsnag\//i],
    dylibs: [/Bugsnag/i],
    manifest: [/com\.bugsnag\./i],
  },
  {
    id: "datadog",
    name: "Datadog RUM",
    category: "Crash & APM",
    paths: [/DatadogCore/i, /DatadogRUM/i, /com\/datadog\/android/i],
    dylibs: [/Datadog/i],
    manifest: [/com\.datadog\.android/i],
  },
  {
    id: "instabug",
    name: "Instabug",
    category: "Crash & APM",
    paths: [/Instabug/i, /com\/instabug\//i],
    dylibs: [/Instabug/i],
    manifest: [/com\.instabug\./i],
  },
  {
    id: "newrelic",
    name: "New Relic Mobile",
    category: "Crash & APM",
    paths: [/NewRelic/i, /com\/newrelic\/agent/i],
    dylibs: [/NewRelic/i],
    manifest: [/com\.newrelic\./i],
  },
  {
    id: "embrace",
    name: "Embrace",
    category: "Crash & APM",
    paths: [/EmbraceIO/i, /io\/embrace\//i],
    dylibs: [/Embrace/i],
    manifest: [/io\.embrace\./i],
  },

  // --- Payments & Monetization ---
  {
    id: "revenuecat",
    name: "RevenueCat",
    category: "Payments & IAP",
    paths: [/RevenueCat/i, /PurchasesHybridCommon/i, /com\/revenuecat\//i],
    dylibs: [/RevenueCat/i],
    manifest: [/com\.revenuecat\./i],
  },
  {
    id: "superwall",
    name: "Superwall",
    category: "Payments & IAP",
    paths: [/SuperwallKit/i, /com\/superwall\//i],
    dylibs: [/SuperwallKit/i],
    manifest: [/com\.superwall\./i],
  },
  {
    id: "adapty",
    name: "Adapty",
    category: "Payments & IAP",
    paths: [/Adapty\.framework/i, /com\/adapty\//i],
    dylibs: [/Adapty/i],
    manifest: [/com\.adapty\./i],
  },
  {
    id: "qonversion",
    name: "Qonversion",
    category: "Payments & IAP",
    paths: [/Qonversion/i, /com\/qonversion\//i],
    dylibs: [/Qonversion/i],
    manifest: [/com\.qonversion\./i],
  },
  {
    id: "stripe",
    name: "Stripe SDK",
    category: "Payments & IAP",
    paths: [/StripeCore/i, /StripePayments/i, /com\/stripe\/android/i],
    dylibs: [/Stripe/i],
    manifest: [/com\.stripe\.android/i],
  },
  {
    id: "braintree",
    name: "Braintree / PayPal",
    category: "Payments & IAP",
    paths: [/BraintreeCore/i, /com\/braintreepayments\//i],
    dylibs: [/Braintree/i],
    manifest: [/com\.braintreepayments\./i],
  },
  {
    id: "plaid",
    name: "Plaid Link",
    category: "Payments & IAP",
    paths: [/LinkKit\.framework/i, /com\/plaid\/link/i],
    dylibs: [/LinkKit/i],
    manifest: [/com\.plaid\./i],
  },
  {
    id: "adyen",
    name: "Adyen",
    category: "Payments & IAP",
    paths: [/Adyen\.framework/i, /com\/adyen\/checkout/i],
    dylibs: [/Adyen/i],
    manifest: [/com\.adyen\./i],
  },

  // --- Game Engines ---
  {
    id: "unity",
    name: "Unity Engine",
    category: "Game Engine",
    paths: [/UnityFramework/i, /libunity\.so$/i, /libil2cpp\.so$/i, /assets\/bin\/Data\/unity/i, /Data\/Managed\/Metadata\/global-metadata\.dat$/i],
    dylibs: [/UnityFramework/i],
    manifest: [/com\.unity3d\.player\.UnityPlayerActivity/i],
  },
  {
    id: "unreal",
    name: "Unreal Engine",
    category: "Game Engine",
    paths: [/libUE4\.so$/i, /libUnreal\.so$/i, /UE4CommandLine\.txt$/i, /cookeddata/i],
    manifest: [/com\.epicgames\.ue4/i, /com\.epicgames\.unreal/i],
  },
  {
    id: "godot",
    name: "Godot Engine",
    category: "Game Engine",
    paths: [/libgodot_android\.so$/i, /\.pck$/i, /org\/godotengine\//i],
    manifest: [/org\.godotengine\./i],
  },
  {
    id: "cocos2dx",
    name: "Cocos2d-x / Cocos Creator",
    category: "Game Engine",
    paths: [/libcocos2d/i, /libcocos\.so$/i, /org\/cocos2dx\//i],
    manifest: [/org\.cocos2dx\./i],
  },

  // --- Cross-Platform Frameworks ---
  {
    id: "react-native",
    name: "React Native",
    category: "Cross-Platform",
    applePrivacyRequired: true,
    paths: [/index\.android\.bundle$/i, /main\.jsbundle$/i, /libreactnativejni\.so$/i, /hermes\.framework/i, /libhermes\.so$/i],
    dylibs: [/hermes/i, /React\.framework/i],
    manifest: [/com\.facebook\.react\./i],
  },
  {
    id: "flutter",
    name: "Flutter",
    category: "Cross-Platform",
    applePrivacyRequired: true,
    paths: [/Flutter\.framework/i, /App\.framework\/flutter_assets/i, /libflutter\.so$/i, /libapp\.so$/i, /flutter_assets\//i],
    dylibs: [/Flutter/i],
    manifest: [/io\.flutter\./i],
  },
  {
    id: "capacitor",
    name: "Ionic Capacitor",
    category: "Cross-Platform",
    paths: [/Capacitor\.framework/i, /capacitor\.config\.json$/i, /public\/capacitor/i],
    dylibs: [/Capacitor/i],
    manifest: [/com\.getcapacitor\./i],
  },
  {
    id: "cordova",
    name: "Apache Cordova",
    category: "Cross-Platform",
    paths: [/cordova\.js$/i, /cordova_plugins\.js$/i, /org\/apache\/cordova/i],
    manifest: [/org\.apache\.cordova/i],
  },
  {
    id: "expo",
    name: "Expo",
    category: "Cross-Platform",
    paths: [/ExpoModulesCore/i, /EXUpdates/i, /expo\.modules\./i],
    dylibs: [/ExpoModulesCore/i],
    manifest: [/expo\.modules\./i],
  },
  {
    id: "xamarin",
    name: "Xamarin / .NET MAUI",
    category: "Cross-Platform",
    paths: [/libmonodroid\.so$/i, /libxamarin-app\.so$/i, /assemblies\/.*\.dll$/i],
    manifest: [/mono\.MonoRuntimeProvider/i],
  },

  // --- Networking & Storage ---
  {
    id: "alamofire",
    name: "Alamofire",
    category: "Networking & Storage",
    applePrivacyRequired: true,
    paths: [/Alamofire\.framework/i],
    dylibs: [/Alamofire/i],
  },
  {
    id: "okhttp",
    name: "OkHttp",
    category: "Networking & Storage",
    paths: [/okhttp3\//i, /META-INF\/.*okhttp/i],
  },
  {
    id: "retrofit",
    name: "Retrofit",
    category: "Networking & Storage",
    paths: [/retrofit2\//i, /META-INF\/.*retrofit/i],
  },
  {
    id: "glide",
    name: "Glide",
    category: "Networking & Storage",
    paths: [/com\/bumptech\/glide/i, /META-INF\/.*glide/i],
  },
  {
    id: "realm",
    name: "MongoDB Realm",
    category: "Networking & Storage",
    applePrivacyRequired: true,
    paths: [/RealmSwift/i, /Realm\.framework/i, /librealm-jni\.so$/i],
    dylibs: [/Realm/i],
  },
  {
    id: "sqlcipher",
    name: "SQLCipher",
    category: "Networking & Storage",
    paths: [/SQLCipher/i, /libsqlcipher\.so$/i],
    dylibs: [/SQLCipher/i],
  },
  {
    id: "kingfisher",
    name: "Kingfisher",
    category: "Networking & Storage",
    paths: [/Kingfisher\.framework/i],
    dylibs: [/Kingfisher/i],
  },
  {
    id: "sdwebimage",
    name: "SDWebImage",
    category: "Networking & Storage",
    applePrivacyRequired: true,
    paths: [/SDWebImage/i],
    dylibs: [/SDWebImage/i],
  },

  // --- Push & Messaging ---
  {
    id: "onesignal",
    name: "OneSignal",
    category: "Push & Messaging",
    applePrivacyRequired: true,
    paths: [/OneSignalFramework/i, /OneSignalCore/i, /com\/onesignal\//i],
    dylibs: [/OneSignal/i],
    manifest: [/com\.onesignal\./i],
  },
  {
    id: "braze",
    name: "Braze (Appboy)",
    category: "Push & Messaging",
    paths: [/BrazeKit/i, /Appboy_iOS_SDK/i, /com\/braze\//i],
    dylibs: [/BrazeKit/i],
    manifest: [/com\.braze\./i],
  },
  {
    id: "intercom",
    name: "Intercom",
    category: "Push & Messaging",
    paths: [/Intercom\.framework/i, /io\/intercom\//i],
    dylibs: [/Intercom/i],
    manifest: [/io\.intercom\./i],
  },
  {
    id: "fcm",
    name: "Firebase Cloud Messaging (FCM)",
    category: "Push & Messaging",
    applePrivacyRequired: true,
    paths: [/FirebaseMessaging/i, /com\/google\/firebase\/messaging/i],
    dylibs: [/FirebaseMessaging/i],
    manifest: [/com\.google\.firebase\.messaging/i],
  },
  {
    id: "airship",
    name: "Airship",
    category: "Push & Messaging",
    paths: [/AirshipCore/i, /com\/urbanairship\//i],
    dylibs: [/Airship/i],
    manifest: [/com\.urbanairship\./i],
  },

  // --- Auth, Social & UI ---
  {
    id: "meta-sdk",
    name: "Meta / Facebook SDK",
    category: "Auth & Social",
    applePrivacyRequired: true,
    paths: [/FBSDKCoreKit/i, /com\/facebook\/FacebookSdk/i],
    dylibs: [/FBSDKCoreKit/i],
    manifest: [/com\.facebook\.sdk\.ApplicationId/i],
    plistKeys: ["FacebookAppID"],
  },
  {
    id: "tiktok-sdk",
    name: "TikTok Open SDK",
    category: "Auth & Social",
    paths: [/TikTokOpenSDK/i, /com\/bytedance\/sdk\/open\/aweme/i],
    dylibs: [/TikTokOpenSDK/i],
    manifest: [/com\.bytedance\.sdk\.open/i],
  },
  {
    id: "google-signin",
    name: "Google Sign-In",
    category: "Auth & Social",
    applePrivacyRequired: true,
    paths: [/GoogleSignIn/i, /com\/google\/android\/gms\/auth/i],
    dylibs: [/GoogleSignIn/i],
    plistKeys: ["GIDClientID"],
  },
  {
    id: "auth0",
    name: "Auth0",
    category: "Auth & Social",
    paths: [/Auth0\.framework/i, /com\/auth0\/android/i],
    dylibs: [/Auth0/i],
    manifest: [/com\.auth0\./i],
  },
  {
    id: "lottie",
    name: "Lottie Animations",
    category: "UI & Media",
    applePrivacyRequired: true,
    paths: [/Lottie\.framework/i, /com\/airbnb\/lottie/i],
    dylibs: [/Lottie/i],
  },
  {
    id: "mapbox",
    name: "Mapbox",
    category: "UI & Media",
    paths: [/MapboxMaps/i, /MapboxCoreMaps/i, /com\/mapbox\//i],
    dylibs: [/Mapbox/i],
    manifest: [/com\.mapbox\./i],
  },
];

/**
 * Match mobile SDKs across bundle paths, Mach-O dylibs, AndroidManifest data, and Info.plist keys.
 * @param {{ paths: string[], dylibs?: string[], manifestStrings?: string[], plistKeys?: string[] }} signals
 */
export function detectSdks({ paths = [], dylibs = [], manifestStrings = [], plistKeys = [] }) {
  const plistSet = new Set(plistKeys);
  const detected = [];

  for (const sdk of SDK_DATABASE) {
    const evidence = [];

    if (sdk.paths) {
      for (const re of sdk.paths) {
        const match = paths.find((p) => re.test(p));
        if (match) {
          evidence.push("path:" + match);
          break;
        }
      }
    }

    if (sdk.dylibs && dylibs.length > 0) {
      for (const re of sdk.dylibs) {
        const match = dylibs.find((d) => re.test(d));
        if (match) {
          evidence.push("dylib:" + match);
          break;
        }
      }
    }

    if (sdk.manifest && manifestStrings.length > 0) {
      for (const re of sdk.manifest) {
        const match = manifestStrings.find((m) => re.test(m));
        if (match) {
          evidence.push("manifest:" + match);
          break;
        }
      }
    }

    if (sdk.plistKeys) {
      for (const key of sdk.plistKeys) {
        if (plistSet.has(key)) {
          evidence.push("plist:" + key);
          break;
        }
      }
    }

    if (evidence.length > 0) {
      detected.push({
        id: sdk.id,
        name: sdk.name,
        category: sdk.category,
        applePrivacyRequired: Boolean(sdk.applePrivacyRequired),
        evidence,
      });
    }
  }

  return detected.sort((a, b) => a.category.localeCompare(b.category) || a.name.localeCompare(b.name));
}
