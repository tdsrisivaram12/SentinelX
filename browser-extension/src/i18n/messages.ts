/**
 * Localization dictionary for Browser Extension & Windows Tray Agent (Section 6.5):
 * Supports English (en), Telugu (te), and Hindi (hi).
 */
export type SupportedLocale = "en" | "te" | "hi";

export interface UiStrings {
  appName: string;
  statusProtected: string;
  statusLimited: string;
  statusPausedSchedule: string;
  statusPanic: string;
  statusOff: string;
  staleOfflineNotice: string;
  heldTitle: string;
  whatWeDid: string;
  btnBlockForever: string;
  btnAllowWithPin: string;
  btnDetails: string;
  pinPromptLabel: string;
  honestDesktopLimit: string;
}

export const TRANSLATIONS: Record<SupportedLocale, UiStrings> = {
  en: {
    appName: "SentinelX",
    statusProtected: "Protected",
    statusLimited: "Limited — Check missing setup",
    statusPausedSchedule: "Paused by schedule",
    statusPanic: "Panic Hold Active",
    statusOff: "Off",
    staleOfflineNotice: "Offline mode — using cached threat database (data may be stale).",
    heldTitle: "Website held for your safety",
    whatWeDid: "Held. Nothing was opened or installed.",
    btnBlockForever: "BLOCK (One tap — never open again)",
    btnAllowWithPin: "ALLOW ONCE (Requires 4-digit PIN)",
    btnDetails: "Details",
    pinPromptLabel: "Enter your 4-digit PIN",
    honestDesktopLimit:
      "Honest limit: Protects Chrome/Edge links and Downloads folder files; cannot stop arbitrary running programs."
  },
  te: {
    appName: "SentinelX",
    statusProtected: "రక్షణలో ఉంది (Protected)",
    statusLimited: "పరిమిత రక్షణ (Limited)",
    statusPausedSchedule: "షెడ్యూల్ ప్రకారం తాత్కాలికంగా నిలిపివేయబడింది",
    statusPanic: "పానిక్ హోల్డ్ ఆన్‌లో ఉంది",
    statusOff: "ఆఫ్‌లో ఉంది",
    staleOfflineNotice: "ఆఫ్‌లైన్ మోడ్ — నిల్వ చేసిన పాత డేటాబేస్ ఉపయోగించబడుతోంది.",
    heldTitle: "మీ భద్రత కోసం ఈ లింక్ నిలిపివేయబడింది",
    whatWeDid: "నిలిపివేయబడింది (Held). ఏదీ తెరవబడలేదు లేదా ఇన్‌స్టాల్ కాలేదు.",
    btnBlockForever: "బ్లాక్ చేయండి (BLOCK — ఒక్క ట్యాప్, శాశ్వతంగా)",
    btnAllowWithPin: "ఒక్కసారి అనుమతించండి (4-అంకెల PIN అవసరం)",
    btnDetails: "వివరాలు",
    pinPromptLabel: "మీ 4-అంకెల PIN నమోదు చేయండి",
    honestDesktopLimit:
      "గమనిక: ఇది బ్రౌజర్ లింక్‌లు మరియు Downloads ఫోల్డర్ ఫైళ్లను మాత్రమే నిలిపివేస్తుంది."
  },
  hi: {
    appName: "SentinelX",
    statusProtected: "सुरक्षित (Protected)",
    statusLimited: "सीमित सुरक्षा (Limited)",
    statusPausedSchedule: "शेड्यूल के अनुसार रुका हुआ है",
    statusPanic: "पैनिक होल्ड चालू है",
    statusOff: "बंद है",
    staleOfflineNotice: "ऑफ़लाइन मोड — कैश किया गया पुराना डेटाबेस उपयोग में है।",
    heldTitle: "आपकी सुरक्षा के लिए यह लिंक रोका गया है",
    whatWeDid: "रोक दिया गया (Held)। कुछ भी खोला या इंस्टॉल नहीं किया गया।",
    btnBlockForever: "ब्लॉक करें (BLOCK — एक टैप, हमेशा के लिए)",
    btnAllowWithPin: "एक बार अनुमति दें (4-अंकों का PIN आवश्यक)",
    btnDetails: "विवरण",
    pinPromptLabel: "अपना 4-अंकों का PIN दर्ज करें",
    honestDesktopLimit:
      "सीमा: यह Chrome/Edge लिंक और Downloads फ़ोल्डर की फ़ाइलों की जाँच करता है; अन्य चल रहे प्रोग्रामों को नहीं रोकता।"
  }
};
