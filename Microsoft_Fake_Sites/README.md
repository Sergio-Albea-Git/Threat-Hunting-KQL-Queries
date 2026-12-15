# Microsoft Fake Sign-In Sites Catalog

> ⚠️ **Defensive use only.** The URLs below are **LIVE, real, un-defanged** phishing
> URLs that impersonate Microsoft sign-in pages, published as a **blocklist / detection**
> feed (like URLhaus / OpenPhish). **Do not visit them or submit credentials.** Consume
> them in proxy/DNS/mail blocks and hunting queries — not in a browser.

This catalog tracks URLs that impersonate Microsoft sign-in (Microsoft 365, Office, Outlook,
Azure AD / **Entra ID**, Live). It is refreshed **hourly** by an automated tracker that
web-searches public phishing feeds and vendor reporting, and it keeps a **rolling 30-day**
window — entries older than that are dropped automatically.

- **Entries:** 674
- **Retention:** rolling 30 days
- **Last updated:** 2026-12-15
- **Maintained by:** PAI Microsoft Fake Sites Tracker (hourly) · source: [Sergio-Albea-Git/Threat-Hunting-KQL-Queries](https://github.com/Sergio-Albea-Git/Threat-Hunting-KQL-Queries)

## Sites

| ID | Brand | Technique | First seen | Source |
| --- | --- | --- | --- | --- |
| mfs-0960 | Microsoft 365 | Credential-phishing landing page behind a fake 'Microsoft 365 service health / outage restored' lure citing real incident EX1550543 | 2026-11-16 | Microsoft Threat Intelligence |
| mfs-0961 | Microsoft 365 | Sibling landing domain in the same M365-outage credential-phishing kit (themelist0.html pattern) | 2026-11-16 | Microsoft Threat Intelligence |
| mfs-0962 | Microsoft 365 | Sender/lure domain impersonating Microsoft 365 Service Health notifications | 2026-11-16 | Microsoft Threat Intelligence |
| mfs-0963 | Microsoft 365 | ESP click-tracking subdomain redirecting to the fake Microsoft sign-in page | 2026-11-16 | Microsoft Threat Intelligence |
| mfs-0964 | Microsoft 365 | Compromised/abused sender domain for the Microsoft 365 outage credential-phishing wave | 2026-11-16 | Microsoft Threat Intelligence |
| mfs-0965 | Microsoft 365 | Open-redirect / click-tracking hop in the Microsoft 365 outage phishing chain | 2026-11-16 | Microsoft Threat Intelligence |
| mfs-0966 | Microsoft 365 | Redirector hostname delivering victims to the fake Microsoft credential page | 2026-11-16 | Microsoft Threat Intelligence |
| mfs-0967 | Microsoft 365 | Abused SendGrid click-tracker fronting the Microsoft 365 outage credential-harvest page | 2026-11-16 | Microsoft Threat Intelligence |
| mfs-0968 | Microsoft 365 | Abused SendGrid click-tracker in the same Microsoft 365 service-health lure campaign | 2026-11-16 | Microsoft Threat Intelligence |
| mfs-0969 | Microsoft OneDrive / Microsoft 365 | Long keyword-stuffed lookalike domain hosting a fake OneDrive shared-file sign-in | 2026-11-17 | Phishunt |
| mfs-0970 | Microsoft 365 / Azure AD | Wildcard cPanel subdomain sprawl spoofing 'login.microsoftonline' billing-verification | 2026-11-17 | Phishunt |
| mfs-0971 | Microsoft Outlook / Office 365 | Free dynamic-DNS host serving a cloned Outlook 365 sign-in | 2026-11-17 | Phishunt / OpenPhish |
| mfs-0972 | Microsoft 365 | Typosquat domain posing as Microsoft security notification portal | 2026-11-17 | Phishunt / OpenPhish |
| mfs-0973 | Microsoft Word / Office | Blogspot-hosted fake Word document gateway leading to credential prompt | 2026-11-17 | Phishunt / OpenPhish |
| mfs-0974 | Microsoft Outlook | Lookalike 'Outlook plugin' domain harvesting mailbox credentials | 2026-11-17 | Phishunt / OpenPhish |
| mfs-0975 | Microsoft 365 | Brand-impersonating 'update required' domain with fake M365 sign-in | 2026-11-17 | Phishunt / OpenPhish |
| mfs-0976 | Microsoft Outlook | Typosquat on a cheap TLD hosting an Outlook webmail credential form | 2026-11-17 | Phishunt / OpenPhish |
| mfs-0977 | Office 365 | Fake 'licensing support' portal collecting Office 365 credentials | 2026-11-17 | Phishunt / OpenPhish |
| mfs-0978 | Microsoft 365 | SKU-named lookalike domain presenting a Microsoft 365 sign-in | 2026-11-17 | Phishunt / OpenPhish |
| mfs-0979 | Microsoft | Subdomain abuse placing 'microsoft' as the left-most label on an unrelated CN domain | 2026-11-17 | Phishunt / OpenPhish |
| mfs-0980 | Microsoft OneDrive | Victim-specific tokenized OneDrive share lure on a SPA phishing kit (hash-routed /matpwp#/main) | 2026-11-17 | Phishunt / OpenPhish |
| mfs-0981 | Microsoft Outlook | Per-recipient Outlook 'verify your token' credential page on shared kit infrastructure | 2026-11-17 | Phishunt / OpenPhish |
| mfs-0982 | Microsoft Outlook | Second host reusing the identical kit path — 'outlook.' subdomain on an alert-themed lookalike | 2026-11-17 | Phishunt / OpenPhish |
| mfs-0983 | Microsoft | Free eu.org delegation hosting a Microsoft account sign-in clone | 2026-11-17 | Phishunt / OpenPhish |
| mfs-0984 | Office 365 | Homoglyph typosquat ('rri' for 'm') with /i/<32-hex> victim-ID credential page | 2026-11-17 | Phishunt / OpenPhish |
| mfs-0985 | Microsoft | Fake Microsoft security-alert portal on an 'email-microsoft' lookalike domain | 2026-11-17 | Phishunt / OpenPhish |
| mfs-0986 | Office 365 | Same /i/<hex> kit as rricrosoft-offices.org — 'office365.' subdomain on alert-themed domain | 2026-11-17 | Phishunt / OpenPhish |
| mfs-0987 | Microsoft Live / Outlook | Spanish-language 'reactivate your account' lure on free iceiy.com hosting | 2026-11-17 | Phishunt / OpenPhish |
| mfs-0988 | Microsoft 365 | 'microsoft' subdomain on a Citrix-themed file-share lookalike leading to an M365 credential prompt | 2026-11-17 | Phishunt / OpenPhish |
| mfs-0989 | Microsoft 365 | Vercel-hosted static clone of the Microsoft sign-in page | 2026-11-17 | OpenPhish |
| mfs-0990 | Microsoft 365 | Deceptive-subdomain typosquat on abused cPanel shared hosting (IP-named parent domain) serving a cloned Entra ID sign-in page | 2026-11-17 | phishunt.io |
| mfs-0991 | Microsoft 365 | Wildcard-subdomain typosquat variant of the same cPanel kit (repeated www./m. labels to pad the hostname) | 2026-11-17 | phishunt.io |
| mfs-0992 | Microsoft 365 / Outlook Web Access | Billing-update lure typosquat on cPanel shared hosting, 'webmail.' label to look like OWA | 2026-11-17 | phishunt.io |
| mfs-0993 | Microsoft 365 | Same billing-update cPanel kit, 'cpanel.' subdomain variant | 2026-11-17 | phishunt.io |
| mfs-0994 | Microsoft 365 | Typosquat credential harvester; triple 'www.' padding pushes the real registrable domain off-screen on mobile | 2026-11-17 | phishunt.io |
| mfs-0995 | Microsoft 365 | Random 8-char DGA-style subdomain per victim on the cPanel billing-verification kit | 2026-11-17 | phishunt.io |
| mfs-0996 | Microsoft 365 | Bare apex of the billing-verification cPanel phishing cluster (new 52-234-33-034 node) | 2026-11-17 | phishunt.io |
| mfs-0997 | Microsoft 365 | Multi-level random-label typosquat on the DigitalOcean-hosted (161.35.102.243) cPanel kit node | 2026-11-17 | phishunt.io |
| mfs-0998 | Microsoft 365 | Typosquat on new cPanel node using zero-padded octets (03-129-34-049) to evade IP-pattern IOC matching | 2026-11-17 | phishunt.io |
| mfs-0999 | Microsoft 365 | Random-subdomain variant on the zero-padded 03-129-34-049 cPanel node | 2026-11-17 | phishunt.io |
| mfs-1000 | Microsoft 365 | Typosquat credential harvester on AWS-hosted (54.37.73.97) cPanel node, zero-padded octets | 2026-11-17 | phishunt.io |
| mfs-1001 | Microsoft 365 | Sibling random-subdomain variant on the same 54-037-73-097 cPanel node | 2026-11-17 | phishunt.io |
| mfs-1002 | Microsoft 365 | Typosquat harvester on DigitalOcean node 134.209.251.140, no 'login.' label (shorter variant) | 2026-11-17 | phishunt.io |
| mfs-1003 | Microsoft 365 | Typosquat harvester on new DigitalOcean node 167.71.169.104 | 2026-11-17 | phishunt.io |
| mfs-1004 | Microsoft account (Live / MSA) | Subdomain-path spoofing on a compromised legitimate .ie domain — brand words placed entirely in DNS labels | 2026-11-17 | phishunt.io |
| mfs-1005 | Microsoft 365 (passwordless / Entra ID) | Static HTML credential-harvest page on a compromised host, RFP/proposal-sharing lure, epoch-ms filename | 2026-11-17 | phishunt.io |
| mfs-1006 | Microsoft 365 | Microsoft 365 outage (incident EX1550543) lure — credential page hosted in an attacker-controlled Oracle Cloud object-storage bucket, reached via SendGrid click-tracking redirect | 2026-11-16 | Cofense Intelligence (Flash Alert ATR 426633) |
| mfs-1007 | Microsoft 365 / Entra ID | Sneaky2FA AiTM reverse-proxy sign-in page hosted on Azure Front Door, reached via abused ActiveCampaign tracking links; steals post-MFA session cookies | 2026-11-17 | KnowBe4 ThreatLabs |
| mfs-1008 | Microsoft 365 / Entra ID | IDN/punycode homoglyph domain hosting a Sneaky2FA AiTM fake Microsoft login at /connect/ | 2026-11-17 | KnowBe4 ThreatLabs |
| mfs-1009 | Microsoft 365 / Entra ID | Abused ActiveCampaign email-marketing click-tracker used as the first hop redirecting to the Sneaky2FA fake Microsoft sign-in page | 2026-11-17 | KnowBe4 ThreatLabs |
| mfs-1010 | Microsoft 365 / Entra ID | Second abused ActiveCampaign tracking hostname for the same Sneaky2FA AiTM chain | 2026-11-17 | KnowBe4 ThreatLabs |
| mfs-1016 | Microsoft 365 | Multi-hop redirector in Microsoft 365 outage (EX1550543) lure chain leading to cloned Entra ID sign-in page | 2026-11-18 | Cyber Security News (Microsoft Threat Intelligence campaign reporting) |
| mfs-1017 | Microsoft 365 | Redirect/phishing parent domain used in Exchange Online outage credential-harvest campaign | 2026-11-18 | Cyber Security News (Microsoft Threat Intelligence campaign reporting) |
| mfs-1018 | Microsoft 365 | Random-subdomain redirector hop between SendGrid click-tracking link and fake Microsoft sign-in page | 2026-11-18 | Cyber Security News (Microsoft Threat Intelligence campaign reporting) |
| mfs-1019 | Microsoft 365 | Tokenized per-recipient redirect (/r/cloupriv/?token=) fronting the Microsoft credential-harvest page | 2026-11-18 | Cyber Security News (Microsoft Threat Intelligence campaign reporting) |
| mfs-1020 | Microsoft 365 | Phishing apex domain (nonsense-word DGA-style label on cheap .cyou TLD) in outage-lure chain | 2026-11-18 | Cyber Security News (Microsoft Threat Intelligence campaign reporting) |
| mfs-1021 | Microsoft 365 | Fake Microsoft /common sign-in endpoint with per-victim ?key= parameter (mimics Entra ID common tenant path) | 2026-11-18 | Cyber Security News (Microsoft Threat Intelligence campaign reporting) |
| mfs-1022 | Microsoft 365 | Attacker-controlled click-tracking redirector on a campaign sender domain (outage-restore lure) | 2026-11-18 | Cyber Security News (Microsoft Threat Intelligence campaign reporting) |
| mfs-1023 | Microsoft 365 | Mail/link subdomain on attacker sender domain used to relay victims to the spoofed Microsoft 365 login | 2026-11-18 | Cyber Security News (Microsoft Threat Intelligence campaign reporting) |
| mfs-1024 | Microsoft 365 | Numbered SendGrid-style click-tracking host redirecting to the Microsoft credential-harvest page | 2026-11-18 | Cyber Security News (Microsoft Threat Intelligence campaign reporting) |
| mfs-1025 | Microsoft 365 / Entra ID | Subdomain-prefix typosquat — 'login.microsoftonline' placed as a subdomain label on an attacker-owned .at domain to fake the real sign-in host | 2026-11-20 | Phishunt (Microsoft tracker) |
| mfs-1026 | Microsoft 365 / Entra ID | Subdomain-prefix typosquat abusing a lookalike HR-SaaS domain (bamboohr.app) to host a fake Entra sign-in page | 2026-11-19 | OpenPhish (via Phishunt) |
| mfs-1027 | Microsoft 365 | Typosquat / hyphen-insertion lookalike domain hosting a cloned Microsoft credential-harvesting login form | 2026-11-20 | Phishunt (Microsoft tracker) |
| mfs-1028 | Microsoft 365 / Copilot | Copilot-themed lure on a 'm365cloud-microsoft' combosquat domain leading to a fake Microsoft sign-in page | 2026-11-20 | Phishunt (Microsoft tracker) |
| mfs-1029 | Microsoft Outlook / Exchange Online | Fake Exchange Online quarantine-digest notification driving victims to an Outlook credential-capture page | 2026-11-20 | Phishunt (Microsoft tracker) |
| mfs-1030 | Microsoft Hotmail / Live | Brandjacked Hotmail apex domain fronting credential-harvesting subdomains (api./usdt.) | 2026-11-20 | Phishunt (Microsoft tracker) |
| mfs-1031 | Microsoft 365 / SharePoint | Device-code OAuth phishing — HTML/SVG attachment redirector to a verification gate and counterfeit SharePoint workspace that feeds the real login.microsoftonline.com/common/oauth2/deviceauth flow | 2026-11-19 | Hornetsecurity Threat Intelligence Lab |
| mfs-1032 | Microsoft 365 / SharePoint | Device-code OAuth phishing infrastructure (second host on the same .cfd lure domain) | 2026-11-19 | Hornetsecurity Threat Intelligence Lab |
| mfs-1033 | Microsoft 365 / SharePoint | Payment-themed document lure host in the device-code OAuth phishing chain to Microsoft sign-in | 2026-11-19 | Hornetsecurity Threat Intelligence Lab |
| mfs-1034 | Microsoft 365 | Billing/invoice-themed lure host in the same device-code phishing cluster targeting M365 token issuance | 2026-11-19 | Hornetsecurity Threat Intelligence Lab |
| mfs-1035 | Microsoft 365 / SharePoint | Cloudflare Workers-hosted redirector (payment-advice variant) into the Microsoft device-code consent flow | 2026-11-19 | Hornetsecurity Threat Intelligence Lab |
| mfs-1036 | Microsoft 365 | Brand-suffix lookalike domain on .studio TLD posing as a Microsoft 365 security-awareness portal to harvest credentials | 2026-11-23 | Phishunt |
| mfs-1037 | Microsoft Outlook | Typosquat/brand-impersonation domain mimicking Outlook mailbox notification alerts (quarantine/held-mail lure) | 2026-11-22 | Phishunt |
| mfs-1038 | Microsoft | Typosquat apex domain (extra 'h' after microsoft) fronting a wildcard-subdomain Microsoft credential-phishing cluster | 2026-11-22 | Phishunt |
| mfs-1039 | Microsoft Defender SmartScreen | Typosquat subdomain abusing a Microsoft security-product name to make the phishing lure look like a safety warning | 2026-11-22 | Phishunt |
| mfs-1040 | Microsoft Rewards | Typosquat subdomain using a Microsoft Rewards incentive lure to funnel victims to a Microsoft account sign-in | 2026-11-22 | Phishunt |
| mfs-1041 | Microsoft | Wildcard/catch-all subdomain on the microsofth.com typosquat cluster, indicating per-victim hostname generation | 2026-11-22 | Phishunt |
| mfs-1042 | Microsoft | Short-label subdomain on the microsofth.com typosquat cluster hosting Microsoft sign-in content | 2026-11-22 | Phishunt |
| mfs-1043 | Microsoft Learn | Typosquat subdomain cloning the Microsoft Learn hostname pattern to lend legitimacy before a credential prompt | 2026-11-22 | Phishunt |
| mfs-1044 | Microsoft | Infrastructure-style subdomain on the microsofth.com typosquat cluster | 2026-11-22 | Phishunt |
| mfs-1045 | Microsoft Outlook | Typosquat subdomain presenting a webmail/Outlook sign-in to harvest Microsoft 365 credentials | 2026-11-22 | Phishunt |
| mfs-1046 | Microsoft OneDrive | Brand-as-domain abuse — 'onedrive' registered as the second-level label under .business to fake a OneDrive for Business file-share sign-in | 2026-11-21 | Phishunt |
| mfs-1047 | Microsoft Entra ID | Subdomain-prefix spoof placing 'login.microsoftonline' in front of a compromised/abused mybluehost.me shared-hosting domain | 2026-11-20 | Phishunt |
| mfs-1048 | Microsoft Entra ID | Deep-nested subdomain spoof ('mail.login.microsoftonline.*') on abused mybluehost.me hosting, targeting Outlook/Exchange sign-in | 2026-11-20 | Phishunt |
| mfs-1049 | Microsoft 365 | Credential-harvest sign-in clone hosted on abused Azure App Service (*.azurewebsites.net) so the page inherits a Microsoft-owned TLS cert and domain | 2026-11-23 | OpenPhish (public feed) |
| mfs-1050 | Microsoft Outlook | Typosquat/lookalike domain serving a fake Outlook webmail UI (urlscan title "mail.outlookmails.de - mail UI") for credential capture | 2026-11-23 | Phishunt |
| mfs-1051 | Microsoft Outlook | Fake Outlook webmail login host on the outlookmails.de lookalike apex | 2026-11-23 | Phishunt |
| mfs-1052 | Microsoft Outlook | Free-PaaS-hosted Outlook sign-in clone on Vercel (disposable *.vercel.app subdomain, instant HTTPS) | 2026-11-23 | Phishunt |
| mfs-1053 | Microsoft 365 (billing/licensing lure) | Deceptive-subdomain chain on a cPanel default hostname — random 8-char label + 'login.microsoftonline-billing-verification-secured-help' prefixed onto *.cpanel.site so the visible left-hand side reads as Microsoft | 2026-11-23 | Phishunt |
| mfs-1054 | Microsoft 365 (billing/licensing lure) | Staging/'test' sibling of the same cPanel deceptive-subdomain kit — same IP-named cpanel.site host, indicating an active kit under development | 2026-11-23 | Phishunt |
| mfs-1055 | Microsoft Teams | Teams meeting-invite typosquat used as a credential/consent lure landing page (bulk-registered .online cluster) | 2026-11-19 | TweetFeed (@patialavii on X) |
| mfs-1056 | Microsoft Teams | Plural variant in the same bulk-registered Teams-invite typosquat cluster | 2026-11-19 | TweetFeed (@patialavii on X) |
| mfs-1057 | Microsoft Teams | Teams-meeting typosquat in the same cluster; urlscan shows it currently serving a registrar default page, i.e. staged infrastructure not yet weaponised | 2026-11-19 | TweetFeed (@patialavii on X) |
| mfs-1061 | Microsoft Outlook | Newly registered combosquat domain hosting fake Outlook sign-in / client download lure | 2026-11-23 | phishunt.io |
| mfs-1062 | Microsoft 365 | Typosquat of login.microsoftonline.com used as credential-harvesting portal | 2026-11-23 | phishunt.io |
| mfs-1063 | OneDrive / SharePoint | Long-string keyword-stuffed lure domain on cheap .autos TLD impersonating a shared document | 2026-11-23 | phishunt.io |
| mfs-1064 | Microsoft OneDrive | Combosquat domain serving fake 'shared document' OneDrive sign-in page | 2026-11-23 | phishunt.io |
| mfs-1065 | Microsoft Teams | Typosquat (microsoft+teams/team-setup) on .top TLD for Teams meeting-join credential lure | 2026-11-23 | phishunt.io |
| mfs-1066 | Microsoft 365 | Brand-impersonation domain posing as an official Microsoft 365 app portal | 2026-11-23 | phishunt.io |
| mfs-1067 | Microsoft 365 | Keyword-stuffed auth-themed lure domain on .live TLD prompting M365 sign-in for 'private files' | 2026-11-23 | phishunt.io |
| mfs-1068 | Microsoft Outlook | Pluralized typosquat of Outlook on novelty .life TLD | 2026-11-22 | phishunt.io |
| mfs-1069 | Microsoft Outlook | Short-suffix typosquat domain used for Outlook webmail credential capture | 2026-11-22 | phishunt.io |
| mfs-1070 | Microsoft Outlook | Doubled-letter typosquat ('maill') for Outlook mail sign-in page | 2026-11-22 | phishunt.io |
| mfs-1071 | Microsoft Outlook | Homoglyph typosquat substituting digit 1 for letter l in 'outlook' | 2026-11-22 | phishunt.io |
| mfs-1072 | Microsoft OneDrive | Combosquat domain hosting fake OneDrive document-preview credential page | 2026-11-22 | phishunt.io |
| mfs-1073 | Microsoft Office 365 | Victim-specific combosquat embedding a target law firm's name with Office 365 branding | 2026-11-22 | phishunt.io |
| mfs-1074 | Microsoft | Homoglyph typosquat using 'rn' to mimic 'm' in microsoftmail | 2026-11-22 | phishunt.io |
| mfs-1075 | Microsoft 365 | Brand combosquat used for fake PDF/document-viewer sign-in prompts | 2026-11-22 | phishunt.io |
| mfs-1076 | Microsoft 365 | Exact brand string 'microsoftonline' on an unrelated novelty TLD | 2026-11-22 | phishunt.io |
| mfs-1077 | Microsoft | Numeric-suffix brand impersonation domain (randomized registration pattern) | 2026-11-22 | phishunt.io |
| mfs-1078 | Microsoft Outlook | Prefix-hyphen typosquat posing as mobile Outlook sign-in | 2026-11-22 | phishunt.io |
| mfs-1079 | Microsoft Hotmail / Live | Typosquat domain targeting legacy Hotmail/Live account holders | 2026-11-22 | phishunt.io |
| mfs-1080 | Microsoft Outlook | Sibling TLD registration of the outlookmc typosquat cluster | 2026-11-21 | phishunt.io |
| mfs-1081 | Microsoft Outlook | Character-swap typosquat ('mall' for 'mail') hosting Outlook sign-in clone | 2026-11-21 | phishunt.io |
| mfs-1082 | Microsoft Outlook | Generic combosquat domain used as Outlook webmail credential portal | 2026-11-21 | phishunt.io |
| mfs-1083 | Microsoft Outlook | Account-verification themed combosquat for credential harvesting | 2026-11-21 | phishunt.io |
| mfs-1084 | Microsoft OneDrive | Shared-document lure domain impersonating OneDrive file access | 2026-11-21 | phishunt.io |
| mfs-1085 | Microsoft 365 | Fake 'Microsoft Connect' corporate portal collecting Entra ID credentials | 2026-11-21 | phishunt.io |
| mfs-1086 | Microsoft | Locale-suffix brand impersonation domain on .live TLD | 2026-11-21 | phishunt.io |
| mfs-1087 | Microsoft | French-language security-alert combosquat for credential phishing | 2026-11-20 | phishunt.io |
| mfs-1088 | Microsoft Outlook | Brand combosquat on commerce TLD hosting Outlook sign-in clone | 2026-11-20 | phishunt.io |
| mfs-1089 | Microsoft Outlook | Organization-targeted combosquat pairing Outlook with a victim-brand token | 2026-11-20 | phishunt.io |
| mfs-1090 | Microsoft | Pluralized brand typosquat on .pro TLD | 2026-11-20 | phishunt.io |
| mfs-1091 | Microsoft 365 | Suffix-appended typosquat of microsoftonline.com for M365 sign-in capture | 2026-11-20 | phishunt.io |
| mfs-1092 | Microsoft / Copilot | AI/Copilot-themed brand impersonation domain luring developer sign-ins | 2026-11-20 | phishunt.io |
| mfs-1093 | Microsoft 365 | Digit-shift typosquat of 'microsoft365' (364 for 365) | 2026-11-20 | phishunt.io |
| mfs-1094 | Microsoft 365 | Mailbox 'sync required' themed combosquat on .online TLD | 2026-11-19 | phishunt.io |
| mfs-1095 | Microsoft Hotmail / Live | Victim-organization combosquat appending '-hotmail' to a target name | 2026-11-19 | phishunt.io |
| mfs-1096 | Microsoft Outlook | Finance-themed Outlook combosquat used for invoice/payment credential lures | 2026-11-19 | phishunt.io |
| mfs-1097 | Microsoft Outlook | Innocuous-looking Outlook combosquat on .info TLD used as sign-in host | 2026-11-19 | phishunt.io |
| mfs-1098 | Microsoft Outlook | 'Demo'-labelled staging domain for an Outlook credential-harvesting kit | 2026-11-19 | phishunt.io |
| mfs-1099 | Microsoft OneDrive | Random-suffix OneDrive combosquat on .click TLD | 2026-11-19 | phishunt.io |
| mfs-1100 | Microsoft OneDrive | Shared-document lure combosquat for OneDrive sign-in capture | 2026-11-19 | phishunt.io |
| mfs-1101 | Microsoft | Random-token brand impersonation domain from a bulk-registration cluster | 2026-11-19 | phishunt.io |
| mfs-1102 | Microsoft | Account-recovery themed combosquat harvesting credentials and MFA codes | 2026-11-19 | phishunt.io |
| mfs-1103 | Microsoft | Fake Microsoft programme/partner site fronting an M365 sign-in page | 2026-11-19 | phishunt.io |
| mfs-1104 | Microsoft 365 / Entra ID | Explicit auth-themed combosquat impersonating Entra ID sign-in | 2026-11-19 | phishunt.io |
| mfs-1105 | Microsoft | Target-name-prefixed combosquat impersonating a tenant-specific Microsoft portal | 2026-11-19 | phishunt.io |
| mfs-1106 | Microsoft 365 | Healthcare-organization combosquat posing as that tenant's Microsoft login | 2026-11-19 | phishunt.io |
| mfs-1107 | Microsoft OneDrive | Media-company combosquat impersonating a branded OneDrive share portal | 2026-11-18 | phishunt.io |
| mfs-1108 | Microsoft Outlook | Mailbox-sync lure combosquat on .cfd TLD | 2026-11-18 | phishunt.io |
| mfs-1109 | Microsoft Outlook | Finance-lure combosquat on .sbs TLD mixing a fake exchange name with Outlook | 2026-11-18 | phishunt.io |
| mfs-1110 | Microsoft OneDrive | Fake 'OneDrive Personal Vault' sign-in combosquat | 2026-11-18 | phishunt.io |
| mfs-1111 | Microsoft | Gaming-themed brand impersonation domain fronting a Microsoft account sign-in | 2026-11-18 | phishunt.io |
| mfs-1112 | Microsoft Azure / Entra ID | Enterprise 'Sovereign Cloud' themed impersonation domain targeting admin credentials | 2026-11-18 | phishunt.io |
| mfs-1113 | Microsoft | Generic brand-impersonation domain from a bulk 'microsoft<word>' registration batch | 2026-11-18 | phishunt.io |
| mfs-1114 | Microsoft 365 | Compound typosquat merging microsoftonline and live brand strings | 2026-11-18 | phishunt.io |
| mfs-1115 | Microsoft 365 | Dropped-character typosquat of microsoftonline ('nline') for sign-in capture | 2026-11-18 | phishunt.io |
| mfs-1116 | Microsoft Bookings | Microsoft Bookings themed combosquat (z-suffix) on .top TLD | 2026-11-18 | phishunt.io |
| mfs-1117 | Microsoft Bookings | Sibling .com registration of the microsoftbookingz lure cluster | 2026-11-18 | phishunt.io |
| mfs-1118 | Microsoft 365 | Exact 'microsoft365' brand string on .studio TLD, apex of a known phishing host tree | 2026-11-18 | phishunt.io |
| mfs-1119 | Microsoft | Fake Microsoft support portal on .help TLD (tech-support + credential phishing) | 2026-11-18 | phishunt.io |
| mfs-1120 | Microsoft OneDrive | Security-themed OneDrive combosquat implying a scan/quarantine of shared files | 2026-11-18 | phishunt.io |
| mfs-1121 | Microsoft Outlook | Generic Outlook combosquat hosting a cloned sign-in page | 2026-11-17 | phishunt.io |
| mfs-1122 | Microsoft Outlook | Automation/bot-themed Outlook combosquat for mailbox credential capture | 2026-11-17 | phishunt.io |
| mfs-1123 | Microsoft Outlook | Reporting-themed Outlook combosquat used as credential landing page | 2026-11-17 | phishunt.io |
| mfs-1124 | Microsoft Office 365 | Account-abbreviation combosquat ('accs') impersonating Office 365 login | 2026-11-17 | phishunt.io |
| mfs-1125 | Microsoft 365 | Security-alert combosquat merging microsoftonline + security on .shop TLD | 2026-11-17 | phishunt.io |
| mfs-1126 | Microsoft 365 | Digit-shift typosquat of microsoft365 on .net TLD | 2026-11-17 | phishunt.io |
| mfs-1127 | Microsoft Teams | Dropped-character typosquat of Microsoft Teams used for meeting-join sign-in lures | 2026-11-17 | phishunt.io |
| mfs-1128 | Microsoft 365 | Dual-brand combosquat (Microsoft + SAP) targeting enterprise SSO credentials | 2026-11-17 | phishunt.io |
| mfs-1129 | Microsoft 365 | Phishing kit on a hijacked/throwaway domain; fake M365 login with offer_ref pointing at the real login.microsoftonline.com to look legitimate | 2026-11-24 | OpenPhish |
| mfs-1130 | Microsoft Outlook | Credential-harvesting Outlook sign-in clone hosted on free Render.com PaaS subdomain | 2026-11-25 | OpenPhish (via phishunt.io) |
| mfs-1131 | Microsoft Outlook / Office 365 | Deep-subdomain brand stuffing — 'outlook.accountonline-officeportal' prefixed onto an unrelated attacker apex to fake an Outlook account portal | 2026-11-24 | phishunt.io Microsoft brand feed |
| mfs-1132 | Microsoft 365 (Entra ID device code) | OAuth device-code phishing — fake Microsoft 'identity verification' page tells victim to generate a code and paste it into the real Microsoft sign-in, granting attacker tokens; reached via Constant Contact → S3 → Cloudflare Workers redirect chain | 2026-11-23 | ThreadLinqs Intelligence (TL-2026-6716) |
| mfs-1142 | Microsoft 365 | AI-generated fake Microsoft sign-in page built with Hugging Face DeepSite and hosted free on Hugging Face Spaces; exfiltrates credentials to a Telegram bot then redirects to real Outlook | 2026-11-24 | Aikido Security |
| mfs-1143 | Microsoft 365 | DeepSite-built Microsoft credential page on Hugging Face Spaces, branded as a target university's 'security portal' | 2026-11-24 | Aikido Security |
| mfs-1144 | Microsoft 365 | DeepSite-built Microsoft sign-in clone on Hugging Face Spaces using a randomized owner handle and benign-looking Space name | 2026-11-24 | Aikido Security |
| mfs-1145 | Microsoft 365 | Multi-hop redirect chain into reverse-proxy (AiTM) fake Microsoft sign-in; recipient address carried in URL fragment | 2026-11-27 | ThreadLinqs Intel (TL-2026-6951) |
| mfs-1146 | Microsoft 365 | Intermediate hop in 'Verify Access' AiTM chain; random subdomain + hex path per recipient | 2026-11-27 | ThreadLinqs Intel (TL-2026-6951) |
| mfs-1147 | Microsoft 365 | Fake verification screen hop preceding Microsoft credential-harvest page | 2026-11-27 | ThreadLinqs Intel (TL-2026-6951) |
| mfs-1148 | Microsoft 365 | Compromised legitimate site used as redirector to Microsoft AiTM phishing page | 2026-11-27 | ThreadLinqs Intel (TL-2026-6951) |
| mfs-1149 | Microsoft 365 / Entra ID | NakedPages phishing framework backend reached via abuse of the real login.microsoftonline.com OAuth authorize endpoint (prompt=none redirect_uri abuse) | 2026-11-20 | Eye Security Labs |
| mfs-1150 | Microsoft 365 / Entra ID | NakedPages credential-harvest page delivered via login.microsoftonline.com open-redirect-style OAuth redirect_uri abuse | 2026-11-20 | Eye Security Labs |
| mfs-1151 | Microsoft 365 / Entra ID | NakedPages variant; Cloudflare Worker CAPTCHA gate fronting the fake Microsoft sign-in | 2026-11-20 | Eye Security Labs |
| mfs-1152 | Microsoft Account / Azure | Typosquat subdomain ('securitusa') on a shared hosting provider serving a fake Microsoft account security page | 2026-11-26 | PhishPin |
| mfs-1153 | Microsoft Account | Free dev-platform hosting (Replit) serving a 'account verification' credential-harvest clone | 2026-11-26 | PhishPin |
| mfs-1154 | Outlook / Microsoft Account | S3 static-website bucket abuse; brand keywords stuffed into the bucket name to spoof an auth redirect | 2026-11-26 | PhishPin |
| mfs-1170 | Microsoft 365 / Entra ID | Fake corporate 'SSO work portal' lure in the AI-event invitation campaign; 'Continue with Microsoft' leads to Kali365 device-code or VoidProxy AiTM capture | 2026-11-21 | ThreatDefence |
| mfs-1171 | Microsoft 365 / Entra ID | Event-registration SSO lure funnelling victims to Microsoft sign-in proxies (VoidProxy AiTM) | 2026-11-21 | ThreatDefence |
| mfs-1172 | Microsoft 365 / Entra ID | Fake meeting-SSO portal in the same event-invite cluster; harvests Microsoft work-account sessions | 2026-11-21 | ThreatDefence |
| mfs-1173 | Microsoft 365 (Anthropic/Claude-themed lure) | Typosquat AI-webinar invite ('webinnar') offering free AI access; 'Sign in with Microsoft' routes to a Microsoft sign-in proxy | 2026-11-21 | ThreatDefence |
| mfs-1174 | Microsoft 365 / Google Workspace | Event-registration lure domain in the AI-events cluster presenting both Microsoft and Google sign-in options | 2026-11-21 | ThreatDefence |
| mfs-1175 | Microsoft 365 / Entra ID | Help-desk impersonation (voice/SMS/Teams) driving victims to a fake Microsoft passkey/MFA enrollment page; AiTM session-token theft | 2026-11-24 | CyberPress |
| mfs-1176 | Microsoft 365 / Entra ID | Fake Microsoft passkey-setup portal used for AiTM credential and session capture, then Graph API abuse | 2026-11-24 | CyberPress |
| mfs-1177 | Microsoft 365 / Entra ID | Wildcard-subdomain phishing (e.g. contoso.add-passkey.com) embedding the victim's company name to spoof a Microsoft passkey enrollment flow | 2026-11-24 | CyberPress |
| mfs-1178 | Microsoft OneDrive | Typosquat/brand-combo NRD hosting fake OneDrive document-share sign-in | 2026-12-01 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1179 | Microsoft Outlook | Typosquat NRD — 'outlook' + vertical keyword, credential harvest | 2026-12-01 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1180 | Microsoft 365 | Typosquat NRD on cheap .click TLD, file-upload lure to O365 login | 2026-12-01 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1181 | Microsoft | Typosquat NRD posing as Microsoft update/security notice | 2026-12-01 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1182 | Microsoft | Typosquat NRD — 'microsoft' + region/department string | 2026-12-01 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1183 | Microsoft 365 | Typosquat NRD, service-health/notification lure to fake M365 sign-in | 2026-12-01 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1184 | Microsoft Entra ID | Typosquat NRD mimicking tenant/organization sign-in prompt | 2026-12-01 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1185 | Microsoft Hotmail/Live | Typosquat NRD — prefix + '-hotmail' pattern used by consumer-account phishing | 2026-12-01 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1186 | Microsoft Outlook | Typosquat NRD — 'outlook' + region string | 2026-11-30 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1187 | Microsoft OneDrive | Typosquat NRD, fake OneDrive share portal | 2026-11-30 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1188 | Microsoft OneDrive | Long-string 'shared document' lure domain → fake M365 sign-in | 2026-11-30 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1189 | Microsoft | Turkish-language 'servis' support-scam typosquat on .site | 2026-11-30 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1190 | Microsoft | Turkish 'iletişim' (contact) support-themed typosquat | 2026-11-30 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1191 | Microsoft Entra ID | Fake auth endpoint typosquat, likely AiTM reverse proxy | 2026-11-30 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1192 | Microsoft Entra ID | MFA/verification-themed typosquat, credential + OTP relay | 2026-11-30 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1193 | Microsoft | Homoglyph typosquat (zero for 'o') on .work TLD | 2026-11-30 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1194 | Microsoft Hotmail/Live | Typosquat NRD targeting consumer Hotmail credentials | 2026-11-30 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1195 | Microsoft Outlook | HTML/attachment-view lure domain leading to Outlook credential page | 2026-11-30 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1196 | Microsoft Outlook / Defender | Misspelled 'outlkook' + fake mail-protection/quarantine lure | 2026-11-29 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1197 | Microsoft | Typosquat NRD posing as Microsoft object-storage/CDN host | 2026-11-29 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1198 | Microsoft OneDrive | Keyword-stuffed document-share lure domain | 2026-11-29 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1199 | Microsoft OneDrive | Typosquat on abuse-heavy .sbs TLD, direct 'login' naming | 2026-11-29 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1200 | Microsoft OneDrive | 'docshare' lure domain, same kit family as onedrive-docshare.com | 2026-11-29 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1201 | Microsoft OneDrive | Shared-file notification lure → fake M365 sign-in | 2026-11-28 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1202 | Microsoft Outlook | Homoglyph ('0utlook') + 'secure portal' typosquat on .cloud | 2026-11-28 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1203 | Microsoft Account | Account-protection/security-alert typosquat | 2026-11-28 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1204 | Microsoft Outlook | Random-token typosquat domain, likely per-victim AiTM infrastructure | 2026-11-28 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1205 | Microsoft | Pluralised typosquat ('microsofts') credential page | 2026-11-28 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1206 | Microsoft | Pluralised typosquat on .org | 2026-11-28 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1207 | Microsoft 365 | Double homoglyph typosquat (micr0soft + 0365) | 2026-11-28 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1208 | Microsoft Hotmail/Live | Hotmail typosquat with numeric suffix | 2026-11-28 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1209 | Microsoft Outlook | 'Secure document' lure typosquat on .tech | 2026-11-28 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1210 | Microsoft Account | Security-alert typosquat harvesting Microsoft account credentials | 2026-11-28 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1211 | Microsoft | Portuguese-language 'segurança' security-alert typosquat | 2026-11-27 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1212 | Microsoft Outlook | Dutch-language 'inloggen' (log in) typosquat | 2026-11-27 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1213 | Microsoft Outlook | Fake Outlook add-in/tool domain used as credential lure | 2026-11-27 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1214 | Microsoft 365 | Exact-brand label on a cheap TLD (.casa) | 2026-11-27 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1215 | Microsoft Outlook | Brand-concatenation typosquat with country code suffix | 2026-11-27 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1216 | Microsoft Entra ID | 'microsoftonline' typosquat — mimics login.microsoftonline.com | 2026-11-27 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1217 | Microsoft | Single-character-append typosquat | 2026-11-27 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1218 | Microsoft Defender | Fake Defender/mail-protection notice typosquat | 2026-11-26 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1219 | Microsoft Outlook | Typosquat NRD, part of an outlook* bulk-registration batch | 2026-11-26 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1220 | Microsoft OneDrive | Random-suffix OneDrive typosquat on .cfd | 2026-11-26 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1221 | Microsoft OneDrive | Secure-file-share lure → counterfeit M365 sign-in | 2026-11-26 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1222 | Microsoft OneDrive | Secure-document lure typosquat | 2026-11-26 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1223 | Microsoft OneDrive | Typosquat NRD, document-share credential harvest | 2026-11-26 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1224 | Microsoft 365 | Brand+generic-noun typosquat | 2026-11-26 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1225 | Microsoft 365 | Exact brand label on .nexus TLD | 2026-11-26 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1226 | Microsoft | Pluralised typosquat sibling of microsoftspros.com | 2026-11-26 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1227 | Microsoft | Spanish-market typosquat ('microsoft' + es) | 2026-11-26 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1228 | Microsoft Entra ID | Likely AiTM reverse-proxy sign-in portal | 2026-11-26 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1229 | Microsoft Entra ID | Direct 'microsoft-login' typosquat on .dev | 2026-11-26 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1230 | Microsoft | Fake Microsoft browser/update domain, likely support-scam or loader lure | 2026-11-26 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1231 | Microsoft Account | Account-protection alert typosquat | 2026-11-26 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1232 | Microsoft Account | Reversed-order brand typosquat mimicking account.microsoft.com | 2026-11-26 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1233 | Microsoft Teams | Meeting/chat-invite lure typosquat | 2026-11-25 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1234 | Microsoft Outlook | Business-theme + 'outlook' NRD batch used for corporate credential lures | 2026-11-25 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1235 | Microsoft Outlook | Procurement/bid-invitation lure domain (same batch) | 2026-11-25 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1236 | Microsoft Outlook | Sector-themed 'outlook' lure domain (same batch) | 2026-11-25 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1237 | Microsoft Outlook | Typosquat on .digital, part of an outlook* bulk batch | 2026-11-25 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1238 | Microsoft Outlook | Name suggests reverse-proxy AiTM relay for Outlook sign-in | 2026-11-25 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1239 | Microsoft Outlook | Typosquat, outlook* .digital bulk batch | 2026-11-25 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1240 | Microsoft Outlook | Typosquat, outlook* .digital bulk batch | 2026-11-25 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1241 | Microsoft Outlook | Typosquat, outlook* .digital bulk batch | 2026-11-25 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1242 | Microsoft Outlook | Typosquat NRD, cross-TLD sibling of outlooklane.net/.digital | 2026-11-25 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1243 | Microsoft 365 | Fake O365 app/install portal typosquat | 2026-11-25 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1244 | Microsoft Entra ID | Token/device-code themed typosquat (consistent with device-code phishing kits) | 2026-11-25 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1245 | Microsoft | Microsoft product-name typosquat used for brand-trust lures | 2026-11-25 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1246 | Microsoft | Turkey-targeted typosquat on .xyz | 2026-11-25 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1247 | Microsoft | Turkey-targeted typosquat, sibling of microsoft-tr.xyz | 2026-11-25 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1248 | Microsoft | Fake update/support portal typosquat on .help | 2026-11-24 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1249 | Microsoft OneDrive | Victim-org-name + OneDrive — targeted document-share phish (Shimmick, construction) | 2026-11-24 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1250 | Microsoft Outlook | Decoy-named Outlook typosquat (French-targeted) | 2026-11-24 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1251 | Microsoft Outlook | Fake Outlook message-reader lure domain | 2026-11-24 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1252 | Microsoft Outlook / OWA | Fake OWA webmail sign-in typosquat | 2026-11-24 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1253 | Microsoft Outlook | Direct 'outlook-login' credential-harvest typosquat | 2026-11-24 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1254 | Microsoft OneDrive | Fake OneDrive support-portal typosquat | 2026-11-24 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1255 | Microsoft OneDrive | 'docshare' document-share lure, .com sibling of onedrive-docshare.net | 2026-11-24 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1256 | Microsoft 365 | Mailbox-quota/'slot' themed O365 credential lure | 2026-11-24 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1257 | Microsoft | Infrastructure-themed typosquat lending false legitimacy | 2026-11-24 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1258 | Microsoft Entra ID | Tenant/organization sign-in typosquat, plural sibling of microsoft-organization.com | 2026-11-24 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1259 | Microsoft Live / Entra ID | Triple-brand-keyword typosquat (microsoft + live + online) | 2026-11-24 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1260 | Microsoft Entra ID | MFA-check themed typosquat, sibling of microsoft-auth-verification.com | 2026-11-24 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1261 | Microsoft | Homoglyph typosquat on the unusual .tel TLD | 2026-11-24 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1262 | Microsoft | Homoglyph typosquat on .top, sibling of micr0soft.work | 2026-11-24 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1263 | Microsoft Hotmail/Live | Hotmail typosquat with doubled-letter suffix | 2026-11-24 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1264 | Microsoft Outlook / Copilot | AI/Copilot-themed Outlook lure domain | 2026-11-24 | phishunt.io (newly registered Microsoft phishing domains) |
| mfs-1267 | Microsoft 365 | Stage-2 S3-hosted fake Adobe Acrobat page in a chain ending at a fake Microsoft identity-verification prompt | 2026-11-23 | Threadlinqs intel (TL-2026-6716) |
| mfs-1268 | Microsoft 365 | EvilTokens device-code phishing — harvests Entra access/refresh tokens, bypassing password and MFA | 2026-11-30 | CyberSecurityNews (EvilTokens post-takedown resurgence) |
| mfs-1269 | Microsoft 365 | EvilTokens Bunny CDN 'access gate' redirector fronting device-code token theft | 2026-11-30 | CyberSecurityNews (EvilTokens post-takedown resurgence) |
| mfs-1270 | Microsoft 365 | EvilTokens CDN access-gate redirector to Microsoft device-code flow | 2026-11-30 | CyberSecurityNews (EvilTokens post-takedown resurgence) |
| mfs-1271 | Microsoft 365 | EvilTokens CDN 'portal gate' redirector to device-code token capture | 2026-11-30 | CyberSecurityNews (EvilTokens post-takedown resurgence) |
| mfs-1272 | Microsoft 365 (Adobe document lure) | Adobe-branded document lure fronting EvilTokens Microsoft device-code sign-in | 2026-11-30 | CyberSecurityNews (EvilTokens post-takedown resurgence) |
| mfs-1273 | Microsoft 365 (Adobe Sign lure) | Victim-org subdomain on an adobesign typosquat, leading to M365 device-code token theft | 2026-11-30 | CyberSecurityNews (EvilTokens post-takedown resurgence) |
| mfs-1274 | Microsoft 365 | Cloudflare Workers 'secure link' share page initiating EvilTokens device-code auth | 2026-11-30 | CyberSecurityNews (EvilTokens post-takedown resurgence) |
| mfs-1275 | Microsoft 365 (fake e-sign lure) | Fake 'Yahoo Sign' e-signature portal fronting M365 device-code token theft; victim org as subdomain | 2026-11-30 | CyberSecurityNews (EvilTokens post-takedown resurgence) |
| mfs-1276 | Microsoft 365 (fake e-sign lure) | Victim-named subdomain on the EvilTokens yahoosign.com e-sign lure infrastructure | 2026-11-30 | CyberSecurityNews (EvilTokens post-takedown resurgence) |
| mfs-1277 | Microsoft 365 (fake e-sign lure) | Victim-named subdomain on EvilTokens yahoosign.com infrastructure | 2026-11-30 | CyberSecurityNews (EvilTokens post-takedown resurgence) |
| mfs-1278 | Microsoft 365 (fake e-sign lure) | Victim-named subdomain on EvilTokens yahoosign.com infrastructure | 2026-11-30 | CyberSecurityNews (EvilTokens post-takedown resurgence) |
| mfs-1279 | Microsoft 365 | Typosquat landing/redirector fronting a fake M365 sign-in flow | 2026-12-01 | phishunt (Google Safe Browsing) |
| mfs-1280 | Office 365 | Typosquat credential-harvest page | 2026-12-01 | phishunt (Google Safe Browsing) |
| mfs-1281 | Microsoft 365 / Entra ID | Typosquat apex with Microsoft-mimicking CDN/login subdomain set | 2026-12-01 | phishunt (Google Safe Browsing) |
| mfs-1282 | Microsoft 365 / Entra ID | Typosquat login subdomain mimicking Microsoft auth hostnames | 2026-12-01 | phishunt (Google Safe Browsing) |
| mfs-1283 | Microsoft Live / Microsoft account | Typosquat impersonating login.live.com | 2026-12-01 | phishunt (Google Safe Browsing) |
| mfs-1284 | Microsoft account | Typosquat account-portal clone | 2026-12-01 | phishunt (Google Safe Browsing) |
| mfs-1285 | Outlook / Exchange Online | Typosquat Outlook webmail sign-in clone | 2026-12-01 | phishunt (Google Safe Browsing) |
| mfs-1286 | Azure AD / Entra ID | Fake aadcdn host serving cloned Entra ID branding assets | 2026-12-01 | phishunt (Google Safe Browsing) |
| mfs-1287 | Azure AD / Entra ID | Fake logincdn asset host for AiTM sign-in clone | 2026-12-01 | phishunt (Google Safe Browsing) |
| mfs-1288 | Microsoft 365 | Fake res.cdn.office.net style resource host supporting the phish kit | 2026-12-01 | phishunt (Google Safe Browsing) |
| mfs-1289 | Microsoft 365 | Lure/landing host in the microsoftspros typosquat cluster | 2026-12-01 | phishunt (Google Safe Browsing) |
| mfs-1290 | OneDrive / Microsoft 365 | Homoglyph (0 for O) OneDrive + DocuSign dual-brand document lure | 2026-11-29 | phishunt (newly registered Microsoft domains) |
| mfs-1296 | Microsoft 365 | Character-omission typosquat (micrsoft) sign-in page | 2026-11-20 | PhishDestroy |
| mfs-1297 | Microsoft account | Brandless 'my account sign-in' lure page harvesting Microsoft credentials | 2026-11-26 | PhishDestroy |
| mfs-1298 | Microsoft Office / Microsoft 365 | Weebly-hosted fake 'Microsoft Office Account' MFA-enrollment form (name, email, password, phone) | 2026-12-02 | PhishDestroy |
| mfs-1300 | Microsoft 365 | MadApe device-code phishing kit — random short path, no password ever requested | 2026-11-30 | Group-IB |
| mfs-1301 | Microsoft 365 | MadApe device-code phishing kit on hijacked/registered business domain | 2026-11-30 | Group-IB |
| mfs-1302 | Microsoft 365 | MadApe kit landing page; PDF lure leads here before Microsoft device-code prompt | 2026-11-30 | Group-IB |
| mfs-1303 | Microsoft 365 | MadApe device-code kit hosted on spoofed-company domain | 2026-11-30 | Group-IB |
| mfs-1304 | Microsoft 365 | MadApe device-code kit, logistics-themed invoice lure | 2026-11-30 | Group-IB |
| mfs-1305 | Microsoft 365 | MadApe root domain serving SharePoint/OneDrive/Teams sign-in templates | 2026-11-30 | Group-IB |
| mfs-1306 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-30 | Group-IB |
| mfs-1307 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-30 | Group-IB |
| mfs-1308 | Microsoft 365 | MadApe kit, 'industry report' document lure to device-code flow | 2026-11-30 | Group-IB |
| mfs-1309 | Microsoft 365 | MadApe kit on lookalike/abused SMB domain | 2026-11-30 | Group-IB |
| mfs-1310 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-30 | Group-IB |
| mfs-1311 | Microsoft 365 | MadApe device-code phishing root domain, spoofed company name | 2026-11-30 | Group-IB |
| mfs-1312 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-30 | Group-IB |
| mfs-1313 | Microsoft 365 | MadApe device-code phishing root domain, trade-services lure | 2026-11-30 | Group-IB |
| mfs-1314 | Microsoft 365 | MadApe kit on domain spoofing a real manufacturer (Koenig) | 2026-11-30 | Group-IB |
| mfs-1315 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-30 | Group-IB |
| mfs-1322 | Office 365 / Exchange Online | AiTM reverse-proxy sign-in page in an HR/benefits-lure campaign also targeting Okta | 2026-11-25 | Datadog Security Labs |
| mfs-1323 | Microsoft 365 | Document-auth lure feeding ClickFix session hijacking / OAuth-consent abuse against M365 | 2026-11-24 | Threadlinqs (citing Huntress research) |
| mfs-1324 | Microsoft 365 | Misspelled event/calendar invite lure to an M365 consent-phishing flow | 2026-11-24 | Threadlinqs (citing Huntress research) |
| mfs-1325 | Microsoft 365 / Entra ID | OAuth token-theft campaign — fake file-share logon page requesting app consent | 2026-11-28 | Cyber Press |
| mfs-1326 | Microsoft 365 / Entra ID | Generic 'SSO' branded consent/credential page in M365 OAuth hijacking operation | 2026-11-28 | Cyber Press |
| mfs-1327 | Microsoft 365 / Entra ID | Finance-themed lure domain in the M365 OAuth token-theft chain | 2026-11-28 | Cyber Press |
| mfs-1328 | Microsoft 365 | Device-code phishing DGA redirector farm (~40 subdomains) | 2026-11-21 | CircleID / WhoisXML API |
| mfs-1329 | Microsoft 365 | Random-host redirector farm fronting M365 device-code flow | 2026-11-21 | CircleID / WhoisXML API |
| mfs-1330 | Microsoft 365 | Device-code phishing infrastructure using spoofed company-name subdomains | 2026-11-21 | CircleID / WhoisXML API |
| mfs-1331 | Microsoft 365 | Mixed random/company-name subdomain redirector farm for device-code phishing | 2026-11-21 | CircleID / WhoisXML API |
| mfs-1332 | Microsoft 365 | Spoofed-company-name subdomain farm feeding M365 device-code prompts | 2026-11-21 | CircleID / WhoisXML API |
| mfs-1333 | Microsoft 365 | Device-code phishing host active in observed DNS query bursts | 2026-11-21 | CircleID / WhoisXML API |
| mfs-1334 | Microsoft 365 | Typosquat cluster member (.app) used in M365 device-code phishing | 2026-11-21 | CircleID / WhoisXML API |
| mfs-1335 | Microsoft 365 | Typosquat variant in the same device-code phishing registration batch | 2026-11-21 | CircleID / WhoisXML API |
| mfs-1336 | Microsoft 365 | Typosquat variant in the same device-code phishing registration batch | 2026-11-21 | CircleID / WhoisXML API |
| mfs-1337 | Microsoft 365 | Letter-transposition typosquat ('recycilng') of a real firm, used for device-code phishing | 2026-11-21 | CircleID / WhoisXML API |
| mfs-1338 | Microsoft 365 | Bare-IP redirector in the Microsoft 365 outage (incident EX1550543) credential-phishing chain | 2026-11-16 | Microsoft Threat Intelligence |
| mfs-1339 | Microsoft 365 | Typosquat/brand-impersonation domain posing as a Microsoft support/admin panel for credential capture | 2026-12-02 | phishunt.io (newly registered Microsoft impersonations) |
| mfs-1340 | Microsoft Outlook | Typosquat domain impersonating Outlook/MSP mail portal for credential harvesting | 2026-12-02 | phishunt.io (newly registered Microsoft impersonations) |
| mfs-1341 | Microsoft Office 365 | Typosquat 'verify your account' credential-phishing domain on cheap .top TLD | 2026-12-02 | phishunt.io (newly registered Microsoft impersonations) |
| mfs-1342 | Microsoft Office 365 | Fake Office 365 sign-in page on typosquat .top domain | 2026-12-02 | phishunt.io (newly registered Microsoft impersonations) |
| mfs-1343 | Microsoft | Brand-impersonation domain (regional Microsoft lure) used for credential/support scam pages | 2026-12-02 | phishunt.io (newly registered Microsoft impersonations) |
| mfs-1344 | Microsoft | Typosquat brand domain for Microsoft account credential harvesting | 2026-12-02 | phishunt.io (newly registered Microsoft impersonations) |
| mfs-1345 | Microsoft Azure / Entra ID | Azure/Entra-themed brand-impersonation domain for admin credential phishing | 2026-12-02 | phishunt.io (newly registered Microsoft impersonations) |
| mfs-1346 | Microsoft | German-language 'Microsoft agency' brand-impersonation domain for credential/support lure | 2026-12-02 | phishunt.io (newly registered Microsoft impersonations) |
| mfs-1347 | Microsoft | Fake Microsoft support portal / tech-support lure leading to sign-in capture | 2026-12-02 | phishunt.io (newly registered Microsoft impersonations) |
| mfs-1348 | Microsoft Hotmail / Live | Typosquat consumer webmail sign-in page for Microsoft account credential theft | 2026-12-02 | phishunt.io (newly registered Microsoft impersonations) |
| mfs-1349 | Microsoft Outlook | Homoglyph typosquat (zero-for-o) hosting a fake Outlook web sign-in | 2026-12-02 | phishunt.io (newly registered Microsoft impersonations) |
| mfs-1361 | Microsoft 365 (DocuSign-themed lure) | MadApe phishing kit host — DocuSign-themed page funnels victim to microsoft.com/devicelogin for device-code token theft | 2026-11-30 | Aegis AI Threat Watch (MadApe kit, Group-IB research) |
| mfs-1362 | Microsoft 365 | Device-code phishing (MadApe PhaaS kit) — lure page pushes victim to real microsoft.com/devicelogin to surrender an OAuth token | 2026-11-30 | ThreadLinqs Intelligence (MadApe kit analysis) |
| mfs-1363 | Microsoft | Typosquat/brand-impersonation domain serving Microsoft credential-harvest page | 2026-12-03 | Phishunt live feed |
| mfs-1364 | Microsoft Teams / SharePoint Online | Subdomain-prefix typosquat ('microsoftonline-sharepoint') hosting fake Teams/SharePoint sign-in | 2026-12-03 | Phishunt live feed |
| mfs-1365 | Microsoft OneDrive | 'com-' prefix deceptive-path typosquat — reads as canada.com but resolves to com-microsoft-onedrive.ca | 2026-12-03 | Phishunt live feed |
| mfs-1377 | Microsoft 365 | Brand+keyword typosquat ('m365' + 'serviceauth') newly registered for credential harvesting | 2026-11-28 | PhishPin |
| mfs-1378 | Microsoft 365 | Hidden-subdomain trick — 'microsoft' placed as the leftmost label of an unrelated domain so the brand shows first in mobile URL bars | 2026-12-04 | PhishPin |
| mfs-1379 | Microsoft account / Microsoft 365 | Multi-label subdomain stacking ('microsoft.account.') on an attacker-owned domain to mimic account.microsoft.com | 2026-12-04 | PhishPin |
| mfs-1380 | Microsoft 365 | Brand + country-code typosquat on .co serving Microsoft-branded sign-in content | 2026-12-04 | PhishPin |
| mfs-1381 | Microsoft account | Abbreviated-brand ('ms-account') lookalike on a support-themed .help TLD, newly registered | 2026-11-27 | PhishPin |
| mfs-1382 | Microsoft account | Generic-portal lookalike mimicking myaccount.microsoft.com with no brand string to typosquat-detect | 2026-11-27 | PhishPin |
| mfs-1383 | Hotmail / Microsoft Live | Hotmail homoglyph/double-vowel typosquat on an abuse-prone TLD | 2026-11-30 | PhishPin |
| mfs-1384 | Outlook / Microsoft 365 | Co-branded hoster+Outlook webmail lure on free Google Firebase hosting | 2026-12-04 | PhishPin |
| mfs-1385 | Outlook / Microsoft 365 | Google App Engine (appspot.com) hosted fake Outlook authentication page | 2026-12-04 | PhishPin |
| mfs-1386 | OneDrive / Microsoft 365 | Punycode/IDN homoglyph of 'microsoftonline' with a 'onedrive' subdomain for document-share credential theft | 2026-12-04 | PhishPin |
| mfs-1387 | OneDrive / Office 365 | Keyword-stuffed OneDrive/Office365 'secure document' page on Google App Engine | 2026-12-04 | PhishPin |
| mfs-1388 | OneDrive / Microsoft 365 | Deep subdomain spoof embedding 'onedrive.com.secure.login' to the left of the real registrable domain | 2026-12-04 | PhishPin |
| mfs-1389 | OneDrive | Hyphen-split OneDrive lookalike on .app, newly registered and staged for file-share credential lures | 2026-11-19 | PhishPin |
| mfs-1390 | SharePoint / Microsoft 365 | SharePoint brand + bait word ('connect') on .online, newly registered for shared-document sign-in lures | 2026-11-30 | PhishPin |
| mfs-1391 | SharePoint | One-character SharePoint typosquat ('shareprint') on .club | 2026-11-29 | PhishPin |
| mfs-1392 | SharePoint | Brand + digit-suffix typosquat registered for SharePoint document-share phishing | 2026-11-25 | PhishPin |
| mfs-1393 | SharePoint / Microsoft 365 | Prefix-padded SharePoint lookalike hosting a credential-harvesting document portal | 2026-12-04 | PhishPin |
| mfs-1394 | SharePoint / Microsoft 365 | Appended-character SharePoint typosquat serving fake file-access sign-in | 2026-12-04 | PhishPin |
| mfs-1395 | SharePoint / Microsoft 365 | Appended-character SharePoint typosquat used for shared-folder credential phishing | 2026-12-04 | PhishPin |
| mfs-1396 | Microsoft Teams | Teams meeting-invite lure domain ('msteamssinvites') on .help, newly registered | 2026-11-28 | PhishPin |
| mfs-1397 | Microsoft Teams | Exact brand name on the abuse-prone .click TLD for Teams sign-in redirection | 2026-11-24 | PhishPin |
| mfs-1398 | Microsoft Teams | Brand + numeric suffix domain posing as a Teams onboarding/training portal to collect Entra credentials | 2026-11-24 | PhishPin |
| mfs-1399 | Microsoft Teams / Microsoft 365 | Reordered brand-token typosquat combining 'teams', 'microsoft' and 'online' to mimic login.microsoftonline.com | 2026-12-04 | PhishPin |
| mfs-1400 | Microsoft Teams | Teams-themed phishing page on free Glitch hosting with randomized project slug | 2026-12-04 | PhishPin |
| mfs-1401 | Microsoft Teams | 'app-msteams' lookalike on .com.cn posing as the Teams desktop app download/sign-in | 2026-12-04 | PhishPin |
| mfs-1402 | Microsoft Azure / Entra ID | Fake Azure portal sign-in on free Firebase hosting targeting admin credentials | 2026-12-04 | PhishPin |
| mfs-1403 | Microsoft Azure / Entra ID | Same fake Azure portal kit mirrored on Firebase's web.app domain for takedown resilience | 2026-12-04 | PhishPin |
| mfs-1404 | Microsoft Azure / Microsoft 365 | Brand-mashup typosquat ('365-azure') for Entra ID credential harvesting | 2026-12-04 | PhishPin |
| mfs-1405 | Microsoft Azure | Random-word + brand ('wendralo-azure') NRD on .life — typical algorithmically generated bulk-registration pattern | 2026-11-26 | PhishPin |
| mfs-1406 | Microsoft Support / Microsoft account | Fake Microsoft Support portal on a .be ccTLD funnelling victims to an account sign-in | 2026-12-04 | PhishPin |
| mfs-1407 | Microsoft Support / Microsoft 365 | Numbered click-tracker subdomain ('click5') on a fake Microsoft support-center domain — per-victim link tracking | 2026-12-04 | PhishPin |
| mfs-1408 | Microsoft Support / Microsoft account | Hyphenated Microsoft support lookalike on the .website TLD | 2026-12-04 | PhishPin |
| mfs-1430 | Microsoft OneDrive | OneDrive-branded apex (sa-onedrive.com) with org-specific subdomain hosting document-share credential lure | 2026-12-03 | phishunt.io live feed |
| mfs-1431 | Microsoft Outlook | Registrable lookalike of outlook.live.com — brand-exact typosquat (GoDaddy-registered, not Microsoft) | 2026-11-25 | PhishDestroy |
| mfs-1432 | Microsoft 365 | Lookalike apex 'microsoftlab.net' with victim-org-named subdomain serving a Microsoft credential-capture sign-in page | 2026-12-03 | phishunt.io (urlscan.io corroborated, score 70/high, password field observed) |
| mfs-1433 | Microsoft 365 | Tenant-branded typosquat ('360bh' = 360 Behavioral Health) hosting a fake Microsoft sign-in; sibling of previously seen 360behavioralhealth-microsoft.com | 2026-12-04 | TweetFeed / @Malwarehunterr (X) |
| mfs-1434 | Microsoft 365 | Credential-relay/WebSocket endpoint ('/ws') of the 360bh-microsoft.com AiTM phishing kit | 2026-12-04 | TweetFeed / @Malwarehunterr (X) |
| mfs-1435 | Microsoft 365 | Victim-tenant-named subdomain on an unrelated apex ('mountmykey.com') serving a branded Microsoft sign-in lure | 2026-12-03 | TweetFeed / @TheM3gatr0n (X) |
| mfs-1436 | Microsoft Teams | Numbered typosquat cluster used for fake Teams meeting-join / sign-in pages | 2026-12-01 | TweetFeed / @_SEAL_Org (X) |
| mfs-1437 | Microsoft Teams | Numbered typosquat cluster used for fake Teams meeting-join / sign-in pages | 2026-12-01 | TweetFeed / @_SEAL_Org (X) |
| mfs-1438 | Microsoft Teams | Numbered typosquat cluster used for fake Teams meeting-join / sign-in pages | 2026-12-01 | TweetFeed / @_SEAL_Org (X) |
| mfs-1439 | Microsoft Teams | Brand-name squat impersonating the Teams web client sign-in | 2026-12-01 | TweetFeed / @_SEAL_Org (X) |
| mfs-1440 | Microsoft Office 365 | O365 credential-harvest kit dropped into /wp-admin/ of a compromised WordPress site | 2026-11-30 | PhishStats (via TweetFeed) |
| mfs-1441 | Microsoft OneDrive | Fake OneDrive document-share portal on a misspelled .cfd apex ('projctdocz') leading to a Microsoft sign-in prompt | 2026-11-25 | TweetFeed / @ShadowOpCode (X) |
| mfs-1442 | Microsoft Teams | Typosquat (doubled 'o') in a Teams-themed credential/social-engineering cluster | 2026-11-17 | TweetFeed / @_SEAL_Org (X) |
| mfs-1443 | Microsoft Teams | Typosquat ('teans' for 'teams') in the same Teams impersonation cluster | 2026-11-17 | TweetFeed / @_SEAL_Org (X) |
| mfs-1444 | Microsoft Teams | Typosquat ('teans' for 'teams') serving Teams-branded sign-in lures | 2026-11-17 | TweetFeed / @_SEAL_Org (X) |
| mfs-1445 | Microsoft Teams | Typosquat (dropped 'f') in Teams impersonation cluster | 2026-11-17 | TweetFeed / @_SEAL_Org (X) |
| mfs-1446 | Microsoft Teams | Transposed-character typosquat ('micrsoft') with Teams prefix | 2026-11-17 | TweetFeed / @_SEAL_Org (X) |
| mfs-1447 | Microsoft Teams | Typosquat (dropped 'f', singular 'team') in Teams impersonation cluster | 2026-11-17 | TweetFeed / @_SEAL_Org (X) |
| mfs-1448 | Microsoft Teams | Brand-abbreviation squat ('msteams') on .pro used for Teams sign-in/meeting lures | 2026-11-16 | ANY.RUN (@anyrun_app via TweetFeed) |
| mfs-1449 | Microsoft Outlook | Typosquat lookalike domain hosting fake Outlook/Microsoft sign-in form | 2026-12-05 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1450 | Microsoft 365 | Brand-suffix typosquat ('<word>-microsoft.com') used for credential-harvest landing page | 2026-12-05 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1451 | Microsoft Outlook | Support/'secure help' themed typosquat for Outlook credential phishing | 2026-12-05 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1452 | Microsoft Outlook | Typosquat domain serving spoofed Outlook Web Access login | 2026-12-05 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1453 | Microsoft Outlook | Fake Outlook helpdesk domain hosting credential capture page | 2026-12-05 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1454 | Microsoft OneDrive | OneDrive brand-concat typosquat on .live TLD, fake document-share sign-in | 2026-12-05 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1455 | Microsoft OneDrive / 365 | Brand-mashup typosquat (onedrive + 365 + live) for shared-file credential lure | 2026-12-05 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1456 | Microsoft Office 365 | Office 365 themed typosquat hosting fake tenant sign-in | 2026-12-05 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1457 | Microsoft 365 | 'noreply' misspelling typosquat mimicking Microsoft notification sender for credential phishing | 2026-12-05 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1458 | Microsoft 365 | Pseudo-legitimate 'cloud service' lookalike used as credential-harvest landing | 2026-12-05 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1459 | Microsoft 365 | Hyphenated Microsoft brand-abuse domain in newly registered phishing cluster | 2026-12-05 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1460 | Microsoft 365 / Exchange Online | Mail-themed Microsoft typosquat for Exchange Online credential phishing | 2026-12-05 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1461 | Microsoft Hotmail / Live | Homoglyph typosquat (l→1) on cheap .top TLD for Live/Hotmail credential capture | 2026-12-05 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1462 | Microsoft OneDrive | Storage-themed OneDrive typosquat ('memory'/quota lure) on .cloud TLD | 2026-12-04 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1463 | Microsoft Word / 365 | Document-viewer lure typosquat prompting Microsoft sign-in to 'open' a Word file | 2026-12-04 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1464 | Microsoft 365 | Security-themed brand typosquat hosting fake account-verification sign-in | 2026-12-04 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1465 | Microsoft 365 | Product-name lookalike domain in newly registered Microsoft phishing cluster | 2026-12-04 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1466 | Microsoft 365 | 'Access/hosting' themed Microsoft typosquat used for credential-harvest portal | 2026-12-04 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1467 | Microsoft 365 | Deliberate-typo sibling of microsoftaccesshosting.com (bitsquat/fat-finger registration) | 2026-12-04 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1468 | Microsoft Hotmail / Live | Hotmail sign-in themed typosquat for Live credential harvesting | 2026-12-04 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1469 | Microsoft Hotmail / Live | Hotmail brand typosquat hosting fake Live sign-in page | 2026-12-04 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1470 | Microsoft Hotmail / Live | Digit-substitution homoglyph typosquat (t→7) on .icu TLD | 2026-12-04 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1471 | Microsoft Bookings / 365 | Microsoft Bookings themed lure domain prompting 365 sign-in to view an appointment | 2026-12-04 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1472 | Microsoft Azure / Entra ID | Azure/Entra portal lookalike typosquat for admin credential theft | 2026-12-04 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1473 | Microsoft 365 | Security-alert themed Microsoft typosquat landing page | 2026-12-03 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1474 | Microsoft Outlook | Turkish-language ('güvenlik' = security) regional Outlook credential-phishing typosquat | 2026-12-03 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1475 | Microsoft Outlook | Fake Outlook support/'care' domain hosting sign-in form | 2026-12-03 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1476 | Microsoft 365 | Geo-suffix brand typosquat ('microsoft'+country) for credential harvesting | 2026-12-03 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1477 | Microsoft 365 / Defender | Fake Microsoft Security Centre alert page harvesting tenant credentials | 2026-12-03 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1478 | Microsoft Teams | Multi-homoglyph Teams typosquat (o→0, l→1) hosting fake Teams meeting/sign-in page | 2026-12-03 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1479 | Microsoft 365 / Entra ID | Direct login-portal impersonation ('login-microsoft') on .cloud TLD, likely AiTM proxy | 2026-12-03 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1480 | Microsoft Hotmail / Live | Character-insertion typosquat of hotmail.com for Live credential capture | 2026-12-03 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1481 | Microsoft OneDrive | Target-organization-prefixed OneDrive lookalike (victim-tailored spearphishing) | 2026-12-03 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1482 | Microsoft 365 | Download/attachment lure domain gating a fake Microsoft sign-in before 'file download' | 2026-12-03 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1483 | Microsoft 365 | Support-case themed Microsoft typosquat for credential phishing | 2026-12-03 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1484 | Microsoft 365 | Fake API/CDN-style Microsoft subdomain-in-hostname typosquat on .win TLD | 2026-12-03 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1485 | Microsoft 365 | Account-protection alert lure domain harvesting Microsoft account credentials | 2026-12-03 | phishunt.io (newly registered Microsoft lookalikes) |
| mfs-1486 | Microsoft 365 | Device-code phishing — branded SharePoint/OneDrive lure page displays a code for microsoft.com/devicelogin | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1487 | Microsoft 365 | Device-code phishing kit root domain (MadApe), 'ms form' lure naming | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1488 | Microsoft 365 | MadApe redirect target hosting the device-code sign-in clone | 2026-12-01 | Group-IB (MadApe kit) via domaintwistex tracking |
| mfs-1489 | Microsoft 365 | MadApe hex-path landing URL — PDF 'encrypted document' lure to device-code flow | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1490 | Microsoft 365 | MadApe hex-path landing URL on compromised/staged business domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1491 | Microsoft 365 | MadApe hex-path landing URL | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1492 | Microsoft 365 | MadApe hex-path landing URL | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1493 | Microsoft 365 | Device-code phishing with fake event-registration lure subdomain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1494 | Microsoft 365 | Device-code phishing — 'accesscode' subdomain serves the code the victim pastes into Microsoft | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1495 | Microsoft 365 | MadApe root domain staging device-code phishing subdomains | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1496 | Microsoft 365 | Device-code phishing subdomain (MadApe) | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1497 | Microsoft 365 / SharePoint | Fake 'secure document' SharePoint page leading to device-code authorization | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1498 | Microsoft 365 | MadApe root domain hosting multiple phishing subdomains | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1499 | Microsoft 365 (DocuSign lure) | DocuSign-branded lure page chaining into Microsoft device-code sign-in | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1500 | Microsoft 365 | MadApe root domain, 'offices' typosquat theme | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1501 | Microsoft 365 / OneDrive | Fake OneDrive 'secure file' share into device-code flow | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1502 | Microsoft 365 | MadApe root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1503 | Microsoft 365 / OneDrive | Generic 'secure file portal' lure fronting Microsoft device-code authorization | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1504 | Microsoft 365 / OneDrive | 'Encrypted folder' lure page to Microsoft device-code sign-in | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1505 | Microsoft 365 / Outlook | Fake 'secure encrypted email' (Purview/OME style) lure into device-code phishing | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1506 | Microsoft 365 | PDF-attachment lure host (MadApe) redirecting to device-code page | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1507 | Microsoft 365 | 'Portal' themed MadApe landing domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1508 | Microsoft 365 | MadApe root domain, IT-helpdesk theme | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1509 | Microsoft 365 | Device-code phishing on low-reputation .cfd TLD | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1510 | Microsoft 365 | Device-code phishing on .cfd TLD (MadApe) | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1511 | Microsoft 365 | MadApe root domain on .online TLD | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1512 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1513 | Microsoft 365 | MadApe root domain masquerading as a US locality site | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1514 | Microsoft 365 | Repurposed spam domain now serving MadApe device-code pages | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1515 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1516 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1517 | Microsoft 365 | MadApe root domain (compromised/staged hobby site) | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1518 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1519 | Microsoft 365 | MadApe root domain using construction/bid-invite lure theme | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1520 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1521 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1522 | Microsoft 365 | MadApe root domain (random-consonant naming) | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1523 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1524 | Microsoft 365 | MadApe root domain serving hex-path device-code pages | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1525 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1526 | Microsoft 365 | Repurposed adult-spam domain now hosting MadApe pages | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1527 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1528 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1529 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1530 | Microsoft 365 | MadApe root domain with research/consultancy lure theme | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1531 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1532 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1533 | Microsoft 365 | MadApe root domain with event-registration subdomains | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1534 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1535 | Microsoft 365 | MadApe root domain (DGA-like random string) | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1536 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1537 | Microsoft 365 | MadApe root domain serving hex-path device-code pages | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1538 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1539 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1540 | Microsoft 365 | Brand-impersonating MadApe root domain (industrial supplier lookalike) | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1541 | Microsoft 365 | Supplier-lookalike MadApe root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1542 | Microsoft 365 | MadApe root domain with 'records' document lure theme | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1543 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1544 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1545 | Microsoft 365 | MadApe device-code phishing root domain on .info | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1546 | Microsoft 365 | Repurposed retail domain hosting MadApe pages | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1547 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1548 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1549 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1550 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1551 | Microsoft 365 | MadApe root domain with fax/voicemail notification lure theme | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1552 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1553 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1554 | Microsoft 365 | MadApe root domain with recruiting/HR lure theme | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1555 | Microsoft 365 | MadApe device-code phishing root domain (random string) | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1556 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1557 | Microsoft 365 | MadApe root domain with security-notification lure theme | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1558 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1559 | Microsoft 365 | Compromised UK hospitality site hosting MadApe device-code pages | 2026-11-25 | Group-IB (MadApe kit) |
| mfs-1560 | Microsoft SharePoint Online | Lookalike subdomain on microsoftonline-sharepoint.online hosting a fake SharePoint/M365 sign-in | 2026-12-07 | phishunt (urlscan/OpenPhish feed) |
| mfs-1561 | Microsoft 365 / Entra ID | Typosquat auth domain serving a cloned login.microsoftonline.com sign-in form | 2026-12-07 | phishunt (urlscan/OpenPhish feed) |
| mfs-1562 | Microsoft | Newly registered typosquat for 'upgrade your Microsoft account' credential lure | 2026-12-08 | phishunt new registrations |
| mfs-1563 | Microsoft 365 / Outlook | Newly registered mail-themed typosquat ('mail reply') for M365 credential harvesting | 2026-12-08 | phishunt new registrations |
| mfs-1564 | Microsoft | Newly registered geo-branded typosquat (Vietnam) for regional sign-in lure | 2026-12-08 | phishunt new registrations |
| mfs-1565 | Microsoft Edge / Microsoft account | Newly registered product-name typosquat on .top TLD | 2026-12-08 | phishunt new registrations |
| mfs-1566 | Microsoft Hotmail / Outlook.com | Pluralized brand typosquat ('hotmails') for webmail credential phishing | 2026-12-08 | phishunt new registrations |
| mfs-1567 | Microsoft Hotmail / Outlook.com | Pluralized brand typosquat registered in same bulk batch as hotmails.tech/.online | 2026-12-08 | phishunt new registrations |
| mfs-1568 | Microsoft Hotmail / Outlook.com | Pluralized brand typosquat, bulk-registered webmail phishing infrastructure | 2026-12-08 | phishunt new registrations |
| mfs-1569 | Microsoft account | Homoglyph typosquat (o→0 twice) for fake Microsoft sign-in | 2026-12-07 | phishunt new registrations |
| mfs-1570 | Microsoft Outlook | Brand-containing newly registered domain used as Outlook sign-in lure host | 2026-12-06 | phishunt new registrations |
| mfs-1571 | Microsoft Outlook | Outlook-branded typosquat for webmail credential capture | 2026-12-06 | phishunt new registrations |
| mfs-1572 | Microsoft | Newly registered brand-abuse domain in Microsoft phishing cluster | 2026-12-06 | phishunt new registrations |
| mfs-1573 | Microsoft Hotmail | Brand+generic-noun typosquat for Hotmail/Outlook.com credential phishing | 2026-12-06 | phishunt new registrations |
| mfs-1574 | Microsoft 365 | Victim-org-prefixed brand domain (tenant-targeted spear-phishing pattern) | 2026-12-06 | phishunt new registrations |
| mfs-1575 | Microsoft 365 | Org-name + Microsoft combo domain for targeted tenant credential phishing | 2026-12-06 | phishunt new registrations |
| mfs-1576 | Microsoft 365 / Entra ID | Direct 'microsoft-login' typosquat hosting fake sign-in | 2026-12-05 | phishunt new registrations |
| mfs-1585 | Microsoft Support / Microsoft account | Deceptive-subdomain phishing — 'microsoft.' prefixed onto attacker apex authorised-support.com | 2026-12-08 | OpenPhish (via phishunt) |
| mfs-1586 | Microsoft Defender / Exchange Online Protection | Quarantined-message lure on attacker apex with brand as subdomain label | 2026-12-08 | OpenPhish (via phishunt) |
| mfs-1587 | Microsoft 365 | 'm365-microsoft' hyphenated typosquat posing as M365 support portal sign-in | 2026-12-08 | OpenPhish (via phishunt) |
| mfs-1588 | Microsoft 365 | Spanish 'reactivate your M365' lure on free iceiy.com hosting | 2026-12-08 | OpenPhish (via phishunt) |
| mfs-1589 | Microsoft Outlook | Typosquat ("outlooksmnail") hosting a fake Outlook/Microsoft webmail sign-in on a cheap .top TLD | 2026-12-08 | phishunt.io (CT + OpenPhish + urlscan aggregation) |
| mfs-1590 | Microsoft account / Entra ID | Credential harvesting page hosted on Azure Blob Storage so the lure sits on a real microsoft-owned *.blob.core.windows.net hostname | 2026-12-01 | PhishDestroy |
| mfs-1591 | Microsoft 365 | Azure Static Website (random-label *.z22.web.core.windows.net) serving a Microsoft sign-in lure, commonly reached via QR code | 2026-12-04 | PhishDestroy |
| mfs-1592 | Microsoft 365 / Entra ID | OAuth-redirect phishing — abuses genuine login.microsoftonline.com authorize links with prompt=none, then redirects to this attacker host to capture the auth code | 2026-12-08 | Island (Threat Research) |
| mfs-1593 | Microsoft 365 / Entra ID | Registered redirect host in the same Microsoft OAuth silent-authorization phishing chain (nested authorize hops) | 2026-12-08 | Island (Threat Research) |
| mfs-1595 | Microsoft / Hotmail | Homoglyph typosquat (hotmaii ← hotmail) rendering a dark Microsoft 'Sign in — Use your Microsoft account' card | 2026-12-08 | PhishDestroy |
| mfs-1599 | Microsoft Office 365 | Firebase Hosting (*.web.app) page showing only 'Redirecting.....' that forwards to the credential-capture stage | 2026-12-08 | PhishDestroy |
| mfs-1600 | Microsoft Outlook / Live | Typosquat credential-harvesting page on cheap .cc domain serving a cloned Outlook web sign-in form | 2026-12-09 | OpenPhish / phishunt.io |
| mfs-1601 | Microsoft 365 / OneDrive | Password-protected PDF 'Project Bid Invitation' attachment leading to a fake OneDrive document drive and a two-step (email then password) Microsoft login clone | 2026-12-09 | Cofense PDC via Threadlinqs (TL-2026-7739) |
| mfs-1602 | Microsoft 365 | Credential POST/exfiltration endpoint behind the fake Microsoft login in the bid-invitation campaign | 2026-12-09 | Cofense PDC via Threadlinqs (TL-2026-7739) |
| mfs-1603 | Microsoft 365 / OneDrive | First-hop redirector embedded in the PDF button; victim email address is carried as a URL path segment before the OneDrive/Microsoft login clone | 2026-12-09 | Cofense PDC via Threadlinqs (TL-2026-7739) |
| mfs-1604 | Microsoft 365 / Entra ID | Open-redirect abuse — genuine login.microsoftonline.com OAuth authorize link with prompt=none bounces to an attacker-registered reply URL hosted in a Google Cloud Storage bucket, which then loads the fake sign-in / device-code lure | 2026-12-08 | Island Security Research |
| mfs-1605 | Microsoft 365 / Entra ID | S3-hosted intermediary landing page in the Microsoft OAuth redirect chain, forwarding victims to a device-code phishing lure | 2026-12-08 | Island Security Research |
| mfs-1611 | Microsoft Account (via Adobe Acrobat decoy) | Abused Constant Contact landing page as the trusted first hop in a device-code phishing chain ending at a fake Microsoft identity-verification page | 2026-11-23 | Cofense PDC via Threadlinqs (TL-2026-6716) |
| mfs-1612 | Microsoft 365 / SharePoint | Typosquat credential-harvest page at end of a multi-stage chain (shortener → Cloudflare CAPTCHA → fake Zoom registration → replica Microsoft sign-in) | 2026-12-10 | Threadlinqs Intelligence (TL-2026-7860) |
| mfs-1613 | Microsoft 365 | Evilginx2 AiTM reverse proxy stealing credentials, session cookies and OAuth tokens after MFA succeeds | 2026-12-10 | Lexfo via GBHackers / Rescana |
| mfs-1614 | Microsoft 365 | Evilginx phishing proxy subdomain fronting the login.microsoftonline.com phishlet | 2026-12-10 | Lexfo via Rescana |
| mfs-1615 | Microsoft 365 | Browser-fingerprinting anti-bot gateway that filters sandboxes before handing victims to the AiTM Microsoft login proxy | 2026-12-10 | Lexfo via Rescana |
| mfs-1616 | Microsoft 365 | Typosquat (tripled 'e') delivery domain redirecting to the Evilginx Microsoft 365 AiTM proxy | 2026-12-10 | Lexfo via Rescana |
| mfs-1617 | Microsoft 365 | Credential-capture reverse proxy (same operator cluster as picis.net) targeting Microsoft sign-in | 2026-12-10 | Lexfo via Rescana |
| mfs-1618 | Microsoft 365 | Device Code Flow phishing (black-queen framework) presenting an attacker-generated Microsoft device code | 2026-12-10 | Lexfo via Rescana |
| mfs-1619 | Microsoft 365 | Homoglyph/typosquat apex ('o356' for 'o365') with 'microsoft' as a left-hand label plus random path token per victim | 2026-12-10 | OpenPhish (via phishunt.io feed) |
| mfs-1620 | Microsoft Outlook | Typosquat fake Outlook webmail sign-in; victim identity passed as a JWT in the ?t= query parameter | 2026-12-10 | OpenPhish (via phishunt.io feed) |
| mfs-1621 | Microsoft account | Spanish-language 'verify your account' typosquat (zero-for-o) hosted on free zya.me subdomain hosting | 2026-12-10 | OpenPhish (via phishunt.io feed) |
| mfs-1622 | Microsoft 365 | Brand-plus-digits phishing page on Vercel free app hosting (same pattern as hotmail-two.vercel.app / microsoft-alpha.vercel.app) | 2026-12-10 | OpenPhish (via phishunt.io feed) |
| mfs-1623 | Microsoft OneDrive | Obfuscated HTML credential-harvest page dropped on a compromised legitimate .cl website | 2026-12-10 | OpenPhish (via phishunt.io feed) |
| mfs-1632 | Microsoft 365 | MadApe kit — PDF lure to intermediary page that supplies a Microsoft device code, bypassing password capture entirely | 2026-11-25 | Group-IB |
| mfs-1633 | Microsoft 365 | MadApe kit — 'encrypted document' lure path leading to Microsoft device-code authorization | 2026-11-25 | Group-IB |
| mfs-1634 | Microsoft 365 | MadApe device-code phishing root domain (PhishEye 'connect-pages-<b>' / '<b>-<kw>' naming family) | 2026-11-25 | Group-IB |
| mfs-1635 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB |
| mfs-1636 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB |
| mfs-1637 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB |
| mfs-1638 | Microsoft 365 | MadApe device-code phishing root domain | 2026-11-25 | Group-IB |
| mfs-1639 | Microsoft 365 | MadApe device-code phishing root domain (.com sibling of the already-tracked planer7.online) | 2026-11-25 | Group-IB |
| mfs-1640 | Microsoft 365 | MadApe device-code phishing root domain (.com sibling of householdwares.co) | 2026-11-25 | Group-IB |
| mfs-1641 | Microsoft 365 | MadApe device-code phishing root domain (.com sibling of healthy39.co) | 2026-11-25 | Group-IB |
| mfs-1642 | Microsoft 365 | MadApe device-code phishing root domain (.com sibling of nngresearch.net) | 2026-11-25 | Group-IB |
| mfs-1643 | Microsoft 365 | MadApe device-code phishing root domain (apex of the already-tracked docusign.cepoffices.com lure) | 2026-11-25 | Group-IB |
| mfs-1644 | Microsoft Teams | Typosquat domain hosting a fake Microsoft Teams/Entra ID sign-in page | 2026-12-11 | phishunt.io (OpenPhish-sourced live feed) |
| mfs-1645 | Microsoft Teams | Typosquat domain, sibling of microsoft-teams-web.com on the same hosting cluster | 2026-12-11 | phishunt.io (OpenPhish-sourced live feed) |
| mfs-1646 | Microsoft Teams | Typosquat Teams meeting-invite lure leading to credential capture | 2026-12-11 | phishunt.io (OpenPhish-sourced live feed) |
| mfs-1647 | Microsoft 365 | ccTLD typosquat of 'microsoftonline' hosting a fake Microsoft sign-in page | 2026-12-11 | phishunt.io (OpenPhish-sourced live feed) |
| mfs-1648 | Microsoft 365 / OneDrive | Subdomain-prefix deception — 'site.com' placed as a label so the URL reads like a legitimate .com host | 2026-12-11 | phishunt.io (OpenPhish-sourced live feed) |
| mfs-1649 | Microsoft OneDrive | OneDrive shared-folder lure using 'mail.com-' prefix deception to fake a trusted host | 2026-12-11 | phishunt.io (OpenPhish-sourced live feed) |
| mfs-1650 | Microsoft OneDrive | Same com-onedrive-folder.com kit, second subdomain variant for OneDrive document-share phishing | 2026-12-11 | phishunt.io (OpenPhish-sourced live feed) |
| mfs-1651 | Microsoft Hotmail / Outlook | Brand-abuse subdomain on hotmail666.com combining crypto (USDT) and Hotmail credential lures | 2026-12-11 | phishunt.io (OpenPhish-sourced live feed) |
| mfs-1652 | Microsoft Hotmail / Outlook | Credential-relay/API backend subdomain for the hotmail666.com Hotmail phishing kit | 2026-12-11 | phishunt.io (OpenPhish-sourced live feed) |
| mfs-1653 | Microsoft Hotmail / Outlook | Free PaaS (Vercel) hosted fake Hotmail/Outlook sign-in page | 2026-12-11 | phishunt.io (OpenPhish-sourced live feed) |
| mfs-1654 | Microsoft 365 | Brand-impersonation typosquat hosting a Microsoft credential-harvest page | 2026-12-13 | OpenPhish (via phishunt.io) |
| mfs-1655 | Microsoft 365 / Azure | Brand-impersonation typosquat serving fake Microsoft cloud sign-in | 2026-12-12 | OpenPhish (via phishunt.io) |
| mfs-1656 | Microsoft 365 / Entra ID | Typosquat prefixing `help-` to microsoftonline to mimic support portal | 2026-12-12 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1657 | Microsoft 365 / Entra ID | Omitted-character typosquat of login.microsoftonline.com | 2026-12-12 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1658 | Microsoft 365 / Entra ID | Exact-string typosquat on a cheap TLD (.site) | 2026-12-12 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1659 | Microsoft | Homoglyph typosquat (zero for 'o') on .app | 2026-12-12 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1660 | Microsoft | Brand+keyword typosquat posing as Microsoft tech support | 2026-12-12 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1661 | Outlook / Microsoft 365 | Brand+keyword typosquat on .services TLD, support-themed lure | 2026-12-12 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1662 | Outlook / Microsoft 365 | Brand+keyword typosquat mimicking Outlook reading pane / message lure | 2026-12-12 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1663 | Outlook / Microsoft 365 | Brand typosquat; sibling of previously reported outlookaim.net | 2026-12-12 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1664 | Outlook / Microsoft 365 | Numbered brand typosquat on .shop (bulk-registered series) | 2026-12-12 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1665 | Microsoft 365 / Entra ID | Typosquat prefixing `review-` for account-review credential lure | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1666 | Microsoft 365 / Exchange Online | Infrastructure-themed typosquat (SMTP relay lure) on .live | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1667 | Microsoft Defender / Microsoft 365 | Security-product impersonation typosquat (quarantine/alert lure) | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1668 | Microsoft Defender / Microsoft 365 | Security-product impersonation typosquat, multi-TLD bulk registration | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1669 | Microsoft Defender / Microsoft 365 | Security-product impersonation typosquat on .info | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1670 | Microsoft Defender / Microsoft 365 | Security-product impersonation typosquat on .store | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1671 | Microsoft | Safety/security-themed typosquat on .help TLD | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1672 | Microsoft 365 | Support-center themed typosquat on .online | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1673 | Microsoft Azure / Microsoft 365 | Cloud-infrastructure themed typosquat (bulk-registered cluster) | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1674 | Microsoft Azure | Cloud-resource themed typosquat in same-day bulk registration batch | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1675 | Microsoft Azure | Azure compute-themed typosquat | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1676 | Microsoft Azure | Azure VM-themed typosquat | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1677 | Microsoft Azure | Azure VM-themed typosquat, same bulk batch | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1678 | Microsoft Azure | Hosting-themed typosquat used for sign-in lures and infra staging | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1679 | Microsoft | Product-name typosquat (IIS) used as credential-page host | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1680 | Microsoft 365 | Brand typosquat on .xyz | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1681 | Microsoft | Exact brand name on novelty TLD (.baby) — brand-abuse squat | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1682 | Office 365 / Microsoft 365 | Copilot/AI-themed brand typosquat | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1683 | Outlook / Microsoft account | Account-verification themed typosquat | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1684 | Outlook / Microsoft 365 | AI-feature themed brand typosquat | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1685 | Outlook / Microsoft 365 | Corporate-webmail themed typosquat | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1686 | Outlook / Microsoft 365 | Support/assistant themed brand typosquat | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1687 | Outlook / Microsoft 365 | Numbered brand typosquat on .shop (bulk series with outlook12/outlook67) | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1688 | Outlook / Microsoft 365 | Numbered brand typosquat on .shop, same bulk-registration cluster | 2026-12-11 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1689 | Microsoft Teams | Teams meeting-invite themed typosquat on .app | 2026-12-10 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1690 | Microsoft OneDrive | Targeted `<victim-brand>-onedrive` file-share lure (document-share phishing) | 2026-12-10 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1691 | Microsoft OneDrive | Targeted `<victim-brand>-onedrive` file-share lure | 2026-12-09 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1692 | Outlook / MSN / Microsoft account | Dual-brand concatenation typosquat | 2026-12-10 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1693 | Outlook / Microsoft 365 | Brand typosquat on .top paired with investment-scam lure | 2026-12-10 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1694 | Outlook / Microsoft 365 | Brand typosquat on .online, sibling of outlookinvest.top | 2026-12-10 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1695 | Outlook / Microsoft 365 | Random-numeric brand typosquat (algorithmically generated pair) | 2026-12-10 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1696 | Outlook / Microsoft 365 | Random-numeric brand typosquat, mirror of outlook-891200.com | 2026-12-10 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1697 | Microsoft 365 / Entra ID | Direct sign-in-page impersonation typosquat on .online | 2026-12-10 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1698 | Microsoft 365 | Inserted-character typosquat in the `microsoftspro/microsoftpro` cluster | 2026-12-10 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1699 | Microsoft | Nonsense-suffix brand typosquat (registrar-bulk pattern) | 2026-12-10 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1700 | Outlook / Microsoft account | Personal-vs-work account themed typosquat | 2026-12-09 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1701 | Outlook / Microsoft 365 | Fake app-download/sign-in typosquat | 2026-12-09 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1702 | Office 365 / Microsoft 365 | Secure-message (encrypted email) themed credential-harvest typosquat | 2026-12-09 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1703 | Office 365 / Microsoft 365 | Brand typosquat used for Office 365 sign-in pages | 2026-12-09 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1704 | Microsoft Teams / Microsoft 365 | Fake Microsoft messenger app typosquat on .live | 2026-12-09 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1705 | Microsoft | Homoglyph typosquat (zero for 'o') on .bid | 2026-12-09 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1706 | Microsoft 365 / Entra ID | Double homoglyph + 'nlline' substitution for microsoftonline365 | 2026-12-09 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1707 | Azure AD / Entra ID | Azure-prefixed microsoftonline typosquat for tenant sign-in lures | 2026-12-09 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1708 | Hotmail / Microsoft account | Hotmail brand typosquat | 2026-12-09 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1709 | Outlook / Microsoft 365 | MCP/AI-integration themed brand typosquat | 2026-12-08 | phishunt.io newly registered Microsoft phishing domains |
| mfs-1710 | Microsoft 365 | Typosquat/brand-combo domain staging a fake Windows/Microsoft security sign-in prompt | 2026-12-14 | phishunt.io (newly registered Microsoft domains) |
| mfs-1711 | Microsoft Live / Microsoft account | Typosquat posing as a Microsoft Live authentication endpoint | 2026-12-14 | phishunt.io (newly registered Microsoft domains) |
| mfs-1712 | Microsoft 365 / Entra ID | Typosquat of login.microsoftonline.com security-alert lure | 2026-12-14 | phishunt.io (newly registered Microsoft domains) |
| mfs-1713 | Microsoft 365 (Exchange Online) | Misspelled 'essentil' typosquat for mailbox/quarantine credential lure | 2026-12-14 | phishunt.io (newly registered Microsoft domains) |
| mfs-1714 | Microsoft Edge / Microsoft account | Brand + random-digit typosquat on cheap .work TLD | 2026-12-14 | phishunt.io (newly registered Microsoft domains) |
| mfs-1715 | Microsoft 365 | Typosquat implying a Microsoft organizational/tenant portal | 2026-12-14 | phishunt.io (newly registered Microsoft domains) |
| mfs-1716 | Microsoft | Pluralized typosquat on .win TLD | 2026-12-14 | phishunt.io (newly registered Microsoft domains) |
| mfs-1717 | Microsoft Outlook | Numbered Outlook typosquat farm on .shop (sibling of outlook66/67/12.shop) | 2026-12-14 | phishunt.io (newly registered Microsoft domains) |
| mfs-1718 | Microsoft Outlook | Numbered Outlook typosquat farm on .shop | 2026-12-13 | phishunt.io (newly registered Microsoft domains) |
| mfs-1719 | Microsoft Outlook | Numbered Outlook typosquat farm on .shop | 2026-12-13 | phishunt.io (newly registered Microsoft domains) |
| mfs-1720 | Microsoft Outlook | Exact brand label on an unusual ccTLD (.cymru) for webmail sign-in lure | 2026-12-13 | phishunt.io (newly registered Microsoft domains) |
| mfs-1721 | Microsoft 365 / SharePoint | 'View document' prefix typosquat for shared-file credential lure | 2026-12-13 | phishunt.io (newly registered Microsoft domains) |
| mfs-1722 | Microsoft Forms / Microsoft 365 | Random-prefix multi-hyphen subdomain-style domain mimicking Microsoft Forms cloud | 2026-12-13 | phishunt.io (newly registered Microsoft domains) |
| mfs-1723 | Microsoft 365 | Hyphenated brand-suffix typosquat posing as a Microsoft portal hub | 2026-12-13 | phishunt.io (newly registered Microsoft domains) |
| mfs-1724 | Hotmail / Microsoft account | Dual-brand typosquat (Hotmail+Microsoft) for consumer account sign-in theft | 2026-12-13 | phishunt.io (newly registered Microsoft domains) |
| mfs-1725 | Microsoft 365 | Fake 'customer support' brand-suffix typosquat | 2026-12-13 | phishunt.io (newly registered Microsoft domains) |
| mfs-1726 | Microsoft 365 (fake 'Email Security Login') | HTML-attachment kit ('December Salaris Bonus') hiding cloned lure in a display:none div, exfil to Telegram Bot API | 2026-12-14 | Threadlinqs Intelligence (TL-2026-8238) |
| mfs-1727 | Microsoft 365 | Stage-2 credential-harvest JavaScript served to victim browsers from a Firebase-hosted site | 2026-12-14 | Threadlinqs Intelligence (TL-2026-8238) |
| mfs-1728 | Microsoft 365 / Entra ID | AiTM reverse-proxy relay (Hostile Harbor / RedLogin variant) behind Cloudflare Turnstile; relays MFA and registers a NO_DEVICE TOTP authenticator | 2026-12-14 | Threadlinqs Intelligence (TL-2026-8272) |
| mfs-1729 | Microsoft 365 / Entra ID | Prior AiTM relay host for the same Hostile Harbor kit (traffic moved to deck-luck.com on 2026-12-02) | 2026-12-14 | Threadlinqs Intelligence (TL-2026-8272) |
| mfs-1730 | Microsoft 365 (via fake Zoom/'Anthropic AI preview' webinar lure) | Multi-hop lure (spoofed GoTo Webinar sender → zpr.io shortener → Cloudflare CAPTCHA → slider CAPTCHA) ending on replica Microsoft and Google sign-in pages | 2026-12-10 | Threadlinqs Intelligence (TL-2026-7860) / Cofense |
| mfs-1731 | Microsoft 365 | AiTM relay landing page (Hostile Harbor kit) behind Cloudflare Turnstile gate | 2026-12-14 | Huntress |
| mfs-1732 | Microsoft 365 | AiTM relay landing page (Hostile Harbor), retired 2026-12-03 | 2026-12-14 | Huntress |
| mfs-1733 | Microsoft 365 | AiTM relay landing page (Hostile Harbor) on compromised .pl host | 2026-12-14 | Huntress |
| mfs-1734 | Microsoft 365 | Cloudflare Pages "Document Expired" lure fronting the AiTM kit | 2026-12-14 | Huntress |
| mfs-1735 | Microsoft 365 | AiTM relay landing page (Hostile Harbor) | 2026-12-14 | Huntress |
| mfs-1736 | Microsoft 365 | Typosquat lure page (Shell/Sheln) first-hop in Hostile Harbor chain | 2026-12-14 | Huntress |
| mfs-1737 | Microsoft 365 | First-hop shared-folder lure redirecting to AiTM kit (retired 2026-12-08) | 2026-12-14 | Huntress |
| mfs-1738 | Microsoft 365 | Compromised-site redirector into the AiTM sign-in page | 2026-12-14 | Huntress |
| mfs-1739 | Microsoft 365 | Hostile Harbor landing domain (historical rotation) | 2026-12-14 | Huntress |
| mfs-1740 | Microsoft 365 | Hostile Harbor landing domain on cheap .shop TLD | 2026-12-14 | Huntress |
| mfs-1741 | Microsoft 365 | Hostile Harbor landing domain (historical) | 2026-12-14 | Huntress |
| mfs-1742 | Microsoft 365 | Hostile Harbor landing domain (historical) | 2026-12-14 | Huntress |
| mfs-1743 | Microsoft 365 | Credential-harvest host parent domain used in password-protected-PDF bid-invitation campaign | 2026-12-09 | Cofense Phishing Defense Center |
| mfs-1744 | Microsoft 365 | SendGrid click-tracking wrapper (account 118254266) in the M365 outage "held messages" campaign | 2026-12-04 | Mimecast / Threadlinqs |
| mfs-1745 | Microsoft 365 | Fake Microsoft sign-in landing page (themelist0.html) in outage-restored lure chain | 2026-12-04 | iTnews / Microsoft Threat Intelligence |
| mfs-1746 | Microsoft 365 | Abused SendGrid tracking subdomain fronting outage-themed Microsoft phish | 2026-12-04 | Threadlinqs |
| mfs-1747 | Microsoft 365 | Free dynamic-DNS redirector observed alongside outage-themed M365 phish | 2026-12-04 | Threadlinqs (community-observed) |

### mfs-0960 — Microsoft 365

```text
https://outagerestored.sbs/topics_pxyk/themelist0.html
```

- **Domain:** `outagerestored.sbs`
- **Technique:** Credential-phishing landing page behind a fake 'Microsoft 365 service health / outage restored' lure citing real incident EX1550543
- **Detection:** Alert on any outbound HTTP to *.sbs hosts with URI path matching /topics_*/themelist0.html; hunt mail for subjects 'Outage – <token>' or 'Restore — 4 messages'
- **Source:** Microsoft Threat Intelligence — https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/
- **Status:** active
- **First seen:** 2026-11-16

### mfs-0961 — Microsoft 365

```text
https://outagefixed.sbs
```

- **Domain:** `outagefixed.sbs`
- **Technique:** Sibling landing domain in the same M365-outage credential-phishing kit (themelist0.html pattern)
- **Detection:** Block newly registered .sbs domains containing 'outage'; correlate first-seen DNS with mail click events referencing EX1550543
- **Source:** Microsoft Threat Intelligence — https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/
- **Status:** active
- **First seen:** 2026-11-16

### mfs-0962 — Microsoft 365

```text
https://moments-notice.com
```

- **Domain:** `moments-notice.com`
- **Technique:** Sender/lure domain impersonating Microsoft 365 Service Health notifications
- **Detection:** Hunt message trace for P1/P2 sender domain moments-notice.com with display names ending 'Outage Notification' or 'Service Health'
- **Source:** Microsoft Threat Intelligence — https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/
- **Status:** active
- **First seen:** 2026-11-16

### mfs-0963 — Microsoft 365

```text
https://em4493.moments-notice.com
```

- **Domain:** `em4493.moments-notice.com`
- **Technique:** ESP click-tracking subdomain redirecting to the fake Microsoft sign-in page
- **Detection:** Flag em####.* tracking subdomains on non-corporate sending domains in proxy logs
- **Source:** Microsoft Threat Intelligence — https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/
- **Status:** active
- **First seen:** 2026-11-16

### mfs-0964 — Microsoft 365

```text
https://planetmaison.com
```

- **Domain:** `planetmaison.com`
- **Technique:** Compromised/abused sender domain for the Microsoft 365 outage credential-phishing wave
- **Detection:** Block at mail gateway and search for inbound mail citing incident ID EX1550543
- **Source:** Microsoft Threat Intelligence — https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/
- **Status:** active
- **First seen:** 2026-11-16

### mfs-0965 — Microsoft 365

```text
https://em.newbooker.com
```

- **Domain:** `em.newbooker.com`
- **Technique:** Open-redirect / click-tracking hop in the Microsoft 365 outage phishing chain
- **Detection:** Proxy rule: any newbooker.com subdomain request following an inbound 'Outage' email click
- **Source:** Microsoft Threat Intelligence — https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/
- **Status:** active
- **First seen:** 2026-11-16

### mfs-0966 — Microsoft 365

```text
https://url.newbooker.com
```

- **Domain:** `url.newbooker.com`
- **Technique:** Redirector hostname delivering victims to the fake Microsoft credential page
- **Detection:** Match URL hosts url*.newbooker.com; recipient-specific paths under /ls/click
- **Source:** Microsoft Threat Intelligence — https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/
- **Status:** active
- **First seen:** 2026-11-16

### mfs-0967 — Microsoft 365

```text
https://u113727626.ct.sendgrid.net/ls/click
```

- **Domain:** `u113727626.ct.sendgrid.net`
- **Technique:** Abused SendGrid click-tracker fronting the Microsoft 365 outage credential-harvest page
- **Detection:** Hunt ct.sendgrid.net /ls/click events whose downstream host is reallifeaccounting.com or *.sbs
- **Source:** Microsoft Threat Intelligence — https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/
- **Status:** active
- **First seen:** 2026-11-16

### mfs-0968 — Microsoft 365

```text
https://u118250677.ct.sendgrid.net/ls/click
```

- **Domain:** `u118250677.ct.sendgrid.net`
- **Technique:** Abused SendGrid click-tracker in the same Microsoft 365 service-health lure campaign
- **Detection:** Alert on SendGrid subuser IDs u1182506xx/u1137276xx appearing in inbound Microsoft-branded mail
- **Source:** Microsoft Threat Intelligence — https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/
- **Status:** active
- **First seen:** 2026-11-16

### mfs-0969 — Microsoft OneDrive / Microsoft 365

```text
https://domain.onedrive-live-shared-folder-attachment-microsoft365.com
```

- **Domain:** `domain.onedrive-live-shared-folder-attachment-microsoft365.com`
- **Technique:** Long keyword-stuffed lookalike domain hosting a fake OneDrive shared-file sign-in
- **Detection:** Regex newly registered domains concatenating 3+ of onedrive|live|shared|attachment|microsoft365
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0970 — Microsoft 365 / Azure AD

```text
https://www.www.znzfgdld.login.microsoftonline-billing-verification-secured-help.51-254-125-38.cpanel.site
```

- **Domain:** `www.www.znzfgdld.login.microsoftonline-billing-verification-secured-help.51-254-125-38.cpanel.site`
- **Technique:** Wildcard cPanel subdomain sprawl spoofing 'login.microsoftonline' billing-verification
- **Detection:** Block *.cpanel.site and alert on FQDNs containing 'microsoftonline-' with an embedded dashed IPv4 label
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0971 — Microsoft Outlook / Office 365

```text
http://login-outlook365.yzz.me
```

- **Domain:** `login-outlook365.yzz.me`
- **Technique:** Free dynamic-DNS host serving a cloned Outlook 365 sign-in
- **Detection:** Deny-list *.yzz.me; flag any hostname combining login+outlook365 on free DDNS zones
- **Source:** Phishunt / OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0972 — Microsoft 365

```text
https://notifications.microsoft-ssl.com
```

- **Domain:** `notifications.microsoft-ssl.com`
- **Technique:** Typosquat domain posing as Microsoft security notification portal
- **Detection:** Hunt for 'microsoft-' prefixed second-level domains not in Microsoft's published domain list
- **Source:** Phishunt / OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0973 — Microsoft Word / Office

```text
https://microsoftwordob.blogspot.com
```

- **Domain:** `microsoftwordob.blogspot.com`
- **Technique:** Blogspot-hosted fake Word document gateway leading to credential prompt
- **Detection:** Alert on *.blogspot.com pages whose title or path contains microsoft/word/office
- **Source:** Phishunt / OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0974 — Microsoft Outlook

```text
https://plugins.sugar-outlook.com
```

- **Domain:** `plugins.sugar-outlook.com`
- **Technique:** Lookalike 'Outlook plugin' domain harvesting mailbox credentials
- **Detection:** Flag any non-Microsoft domain containing the token 'outlook' serving an auth form
- **Source:** Phishunt / OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0975 — Microsoft 365

```text
https://microsoft365updates.com
```

- **Domain:** `microsoft365updates.com`
- **Technique:** Brand-impersonating 'update required' domain with fake M365 sign-in
- **Detection:** Newly observed domain monitoring on microsoft365* registrations; block at DNS
- **Source:** Phishunt / OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0976 — Microsoft Outlook

```text
http://outlookmail.social
```

- **Domain:** `outlookmail.social`
- **Technique:** Typosquat on a cheap TLD hosting an Outlook webmail credential form
- **Detection:** Monitor .social/.sbs/.cfd registrations containing outlook|hotmail|m365
- **Source:** Phishunt / OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0977 — Office 365

```text
http://office365licensingsupport.com
```

- **Domain:** `office365licensingsupport.com`
- **Technique:** Fake 'licensing support' portal collecting Office 365 credentials
- **Detection:** Alert on domains pairing office365 with support|licensing|billing keywords
- **Source:** Phishunt / OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0978 — Microsoft 365

```text
http://microsoft365businessbasic.com
```

- **Domain:** `microsoft365businessbasic.com`
- **Technique:** SKU-named lookalike domain presenting a Microsoft 365 sign-in
- **Detection:** Hunt DNS for Microsoft product-SKU strings (businessbasic, e3, e5) in non-Microsoft domains
- **Source:** Phishunt / OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0979 — Microsoft

```text
http://microsoft.updata.net.cn
```

- **Domain:** `microsoft.updata.net.cn`
- **Technique:** Subdomain abuse placing 'microsoft' as the left-most label on an unrelated CN domain
- **Detection:** Detect 'microsoft' as a subdomain label where the registrable domain is not microsoft.com
- **Source:** Phishunt / OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0980 — Microsoft OneDrive

```text
https://onedrive.at-us.therelayservice.com/matpwp#/main?type=onedrive&locale=en&token=klb1x-bsfowhfwldwy5w5kex8sqynzrdesvfmnxmjl0tdf7uku8us441ssdv8qxwab7r07sx8d2tcaaxbilw7jrzwi1bt5g3m5qzpqncstyknfwj-yqfe_r7n9a3fu-ucws29093snwgphbneuqsxk8mdo1puqplqq_lyyy-z2vqt0erqcmg8tcawlfl4sskggccbqduptoyfosujteijqvlgjpzlcwk0wzrnqxxdxcdnwju5qyv2u4bj3idzgs8v6qa5yn4seek0heypiiacbhbz-jsqmkneijig233aier9rnsfanl5bt7eowf4952rktiz7odbtltsmxsfazcm3ga1xvespeobe4utzckdaigmdsculmol47bkalfeo3zqnkpb9hw-0acrojr0rpyclysnuwlrdsj3cwj5fljekfatvnxgqf6t6guofe50es9j4ljrt51cmwecxfrx7gnrdtg4vqsf_loqemh0n9qs_6pgwf78nhmzq2uzw-h3syvcvq9ymx-socacp8xhredrbz2z64w4xkxwty3fqjcnrfittqfgpdtnzmyg77ykywog3xcnqzclem2_oylu4f8ynj210a8hcdlwhk_kfpo-l-rvhhjwr8rvlblvvkztoo5nswd6zvqyiyh6c14wlbgmps9-4hbixryj-niycq2ngj7cha9mbmdeuln-4mx3i54
```

- **Domain:** `onedrive.at-us.therelayservice.com`
- **Technique:** Victim-specific tokenized OneDrive share lure on a SPA phishing kit (hash-routed /matpwp#/main)
- **Detection:** Proxy rule for URI fragment '#/main?type=onedrive' and very long single-use token query strings
- **Source:** Phishunt / OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0981 — Microsoft Outlook

```text
https://outlook.verifytoken.com/s/63bzgfsvbwsfcdx7y9/584dd8/90eab167-7429-489f-99f6-ce86e8d0d81a
```

- **Domain:** `outlook.verifytoken.com`
- **Technique:** Per-recipient Outlook 'verify your token' credential page on shared kit infrastructure
- **Detection:** Hunt URI pattern /s/<18-char>/<6-hex>/<uuid> across any host; pivot on the shared path 63bzgfsvbwsfcdx7y9
- **Source:** Phishunt / OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0982 — Microsoft Outlook

```text
https://outlook.webaccess-alert.com/s/63bzgfsvbwsfcdx7y9/584dd8/90eab167-7429-489f-99f6-ce86e8d0d81a
```

- **Domain:** `outlook.webaccess-alert.com`
- **Technique:** Second host reusing the identical kit path — 'outlook.' subdomain on an alert-themed lookalike
- **Detection:** Correlate hosts sharing the path /s/63bzgfsvbwsfcdx7y9/584dd8/ to enumerate the actor's domain pool
- **Source:** Phishunt / OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0983 — Microsoft

```text
https://microsoftjk.eu.org
```

- **Domain:** `microsoftjk.eu.org`
- **Technique:** Free eu.org delegation hosting a Microsoft account sign-in clone
- **Detection:** Block *.eu.org registrations containing brand tokens; low-reputation free-zone policy
- **Source:** Phishunt / OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0984 — Office 365

```text
https://office365.rricrosoft-offices.org/i/df3667320560f4a8a9918ef9f3f4c4383
```

- **Domain:** `office365.rricrosoft-offices.org`
- **Technique:** Homoglyph typosquat ('rri' for 'm') with /i/<32-hex> victim-ID credential page
- **Detection:** Detect rn/rri/vv homoglyph substitutions of 'microsoft'; alert on URI pattern /i/[a-f0-9]{32,33}
- **Source:** Phishunt / OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0985 — Microsoft

```text
https://security.email-microsoft.com/diyc_smavt1av3ltaq
```

- **Domain:** `security.email-microsoft.com`
- **Technique:** Fake Microsoft security-alert portal on an 'email-microsoft' lookalike domain
- **Detection:** Flag FQDNs where 'microsoft' is a suffix label of a non-Microsoft registrable domain
- **Source:** Phishunt / OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0986 — Office 365

```text
https://office365.internal-alerts.com/i/d5b9af0d256f14c03ab8396a78d3687bf
```

- **Domain:** `office365.internal-alerts.com`
- **Technique:** Same /i/<hex> kit as rricrosoft-offices.org — 'office365.' subdomain on alert-themed domain
- **Detection:** Pivot on shared kit URI /i/[a-f0-9]{33} to cluster office365.* subdomains across new domains
- **Source:** Phishunt / OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0987 — Microsoft Live / Outlook

```text
http://reactivar-micr osoft-live.iceiy.com
```

- **Domain:** `reactivar-micr osoft-live.iceiy.com`
- **Technique:** Spanish-language 'reactivate your account' lure on free iceiy.com hosting
- **Detection:** Block *.iceiy.com; hunt Spanish keywords reactivar|verificar|cuenta combined with microsoft|live
- **Source:** Phishunt / OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0988 — Microsoft 365

```text
https://microsoft.citrix-sharing.com
```

- **Domain:** `microsoft.citrix-sharing.com`
- **Technique:** 'microsoft' subdomain on a Citrix-themed file-share lookalike leading to an M365 credential prompt
- **Detection:** Alert on brand-crossover domains (microsoft label under citrix/dropbox/docusign-themed domains)
- **Source:** Phishunt / OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0989 — Microsoft 365

```text
https://microsoft-alpha.vercel.app
```

- **Domain:** `microsoft-alpha.vercel.app`
- **Technique:** Vercel-hosted static clone of the Microsoft sign-in page
- **Detection:** Block *.vercel.app subdomains containing microsoft|outlook|onedrive|office; monitor cert transparency
- **Source:** OpenPhish — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0990 — Microsoft 365

```text
https://m.www.znzfgdld.login.microsoftonline-billing-verification-secured-help.51-254-125-38.cpanel.site
```

- **Domain:** `m.www.znzfgdld.login.microsoftonline-billing-verification-secured-help.51-254-125-38.cpanel.site`
- **Technique:** Deceptive-subdomain typosquat on abused cPanel shared hosting (IP-named parent domain) serving a cloned Entra ID sign-in page
- **Detection:** Alert on DNS/proxy requests to any FQDN containing 'microsoftonline-' plus '.cpanel.site'; the dash-separated-IP label is a reliable pivot
- **Source:** phishunt.io — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0991 — Microsoft 365

```text
https://www.m.www.znzfgdld.login.microsoftonline-billing-verification-secured-help.51-254-125-38.cpanel.site
```

- **Domain:** `www.m.www.znzfgdld.login.microsoftonline-billing-verification-secured-help.51-254-125-38.cpanel.site`
- **Technique:** Wildcard-subdomain typosquat variant of the same cPanel kit (repeated www./m. labels to pad the hostname)
- **Detection:** Flag hostnames with 4+ labels before a 'microsoftonline-*' string, or repeated 'www.' labels in one FQDN
- **Source:** phishunt.io — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0992 — Microsoft 365 / Outlook Web Access

```text
https://webmail.login-microsoft-update-billing-online-secure-mainapp.20-14-89-105.cpanel.site
```

- **Domain:** `webmail.login-microsoft-update-billing-online-secure-mainapp.20-14-89-105.cpanel.site`
- **Technique:** Billing-update lure typosquat on cPanel shared hosting, 'webmail.' label to look like OWA
- **Detection:** Block *.cpanel.site outright if unused; otherwise hunt 'login-microsoft-update-billing' in TLS SNI/HTTP Host headers
- **Source:** phishunt.io — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0993 — Microsoft 365

```text
https://cpanel.login-microsoft-update-billing-online-secure-mainapp.20-14-89-105.cpanel.site
```

- **Domain:** `cpanel.login-microsoft-update-billing-online-secure-mainapp.20-14-89-105.cpanel.site`
- **Technique:** Same billing-update cPanel kit, 'cpanel.' subdomain variant
- **Detection:** Pivot on the shared parent 'login-microsoft-update-billing-online-secure-mainapp' to enumerate sibling subdomains
- **Source:** phishunt.io — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0994 — Microsoft 365

```text
https://www.www.www.login.microsoftonline-billing-verification-secured-help.8-219-97-148.cpanel.site
```

- **Domain:** `www.www.www.login.microsoftonline-billing-verification-secured-help.8-219-97-148.cpanel.site`
- **Technique:** Typosquat credential harvester; triple 'www.' padding pushes the real registrable domain off-screen on mobile
- **Detection:** Regex on hostname for '(www\.){2,}' — legitimate Microsoft hosts never repeat the www label
- **Source:** phishunt.io — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0995 — Microsoft 365

```text
https://aflryvbz.microsoftonline-billing-verification-secured-help.52-234-33-034.cpanel.site
```

- **Domain:** `aflryvbz.microsoftonline-billing-verification-secured-help.52-234-33-034.cpanel.site`
- **Technique:** Random 8-char DGA-style subdomain per victim on the cPanel billing-verification kit
- **Detection:** Hunt 8-character all-lowercase-consonant subdomain labels preceding 'microsoftonline-billing-verification'
- **Source:** phishunt.io — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0996 — Microsoft 365

```text
https://microsoftonline-billing-verification-secured-help.52-234-33-034.cpanel.site
```

- **Domain:** `microsoftonline-billing-verification-secured-help.52-234-33-034.cpanel.site`
- **Technique:** Bare apex of the billing-verification cPanel phishing cluster (new 52-234-33-034 node)
- **Detection:** Block the full parent domain, not just observed subdomains — the kit resolves arbitrary wildcard hosts
- **Source:** phishunt.io — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0997 — Microsoft 365

```text
https://rgnmsfve.mgsfpgkn.zyg.login.microsoftonline-billing-verification-secured-help.161-35-102-243.cpanel.site
```

- **Domain:** `rgnmsfve.mgsfpgkn.zyg.login.microsoftonline-billing-verification-secured-help.161-35-102-243.cpanel.site`
- **Technique:** Multi-level random-label typosquat on the DigitalOcean-hosted (161.35.102.243) cPanel kit node
- **Detection:** Count labels: >6 DNS labels on a host containing 'microsoftonline' is almost always this kit
- **Source:** phishunt.io — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0998 — Microsoft 365

```text
https://www.login.microsoftonline-billing-verification-secured-help.03-129-34-049.cpanel.site
```

- **Domain:** `www.login.microsoftonline-billing-verification-secured-help.03-129-34-049.cpanel.site`
- **Technique:** Typosquat on new cPanel node using zero-padded octets (03-129-34-049) to evade IP-pattern IOC matching
- **Detection:** Normalize zero-padded octets in dash-IP hostnames before matching your existing IOC list, or you will miss these
- **Source:** phishunt.io — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-0999 — Microsoft 365

```text
https://www.cbndbysw.login.microsoftonline-billing-verification-secured-help.03-129-34-049.cpanel.site
```

- **Domain:** `www.cbndbysw.login.microsoftonline-billing-verification-secured-help.03-129-34-049.cpanel.site`
- **Technique:** Random-subdomain variant on the zero-padded 03-129-34-049 cPanel node
- **Detection:** Pivot passive DNS on the parent domain to pre-emptively block unseen random subdomains
- **Source:** phishunt.io — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1000 — Microsoft 365

```text
https://www.vkpsourd.login.microsoftonline-billing-verification-secured-help.54-037-73-097.cpanel.site
```

- **Domain:** `www.vkpsourd.login.microsoftonline-billing-verification-secured-help.54-037-73-097.cpanel.site`
- **Technique:** Typosquat credential harvester on AWS-hosted (54.37.73.97) cPanel node, zero-padded octets
- **Detection:** Hunt HTTP Host headers matching 'microsoftonline-billing' regardless of subdomain entropy
- **Source:** phishunt.io — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1001 — Microsoft 365

```text
https://www.wthpqpte.login.microsoftonline-billing-verification-secured-help.54-037-73-097.cpanel.site
```

- **Domain:** `www.wthpqpte.login.microsoftonline-billing-verification-secured-help.54-037-73-097.cpanel.site`
- **Technique:** Sibling random-subdomain variant on the same 54-037-73-097 cPanel node
- **Detection:** One blocklist entry on the parent domain covers all siblings; monitor new cert issuance via crt.sh for the parent
- **Source:** phishunt.io — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1002 — Microsoft 365

```text
https://www.gttgvoej.microsoftonline-billing-verification-secured-help.134-209-251-140.cpanel.site
```

- **Domain:** `www.gttgvoej.microsoftonline-billing-verification-secured-help.134-209-251-140.cpanel.site`
- **Technique:** Typosquat harvester on DigitalOcean node 134.209.251.140, no 'login.' label (shorter variant)
- **Detection:** Do not require the 'login.' label when matching this cluster — some nodes omit it
- **Source:** phishunt.io — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1003 — Microsoft 365

```text
https://www.login.microsoftonline-billing-verification-secured-help.167-71-169-104.cpanel.site
```

- **Domain:** `www.login.microsoftonline-billing-verification-secured-help.167-71-169-104.cpanel.site`
- **Technique:** Typosquat harvester on new DigitalOcean node 167.71.169.104
- **Detection:** Add ASN-level awareness: this cluster rotates across DigitalOcean/Azure/OVH IP-named cPanel hosts hourly
- **Source:** phishunt.io — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1004 — Microsoft account (Live / MSA)

```text
https://account.microsoft.signin.resetting.password.21512121.dogsitters.ie
```

- **Domain:** `account.microsoft.signin.resetting.password.21512121.dogsitters.ie`
- **Technique:** Subdomain-path spoofing on a compromised legitimate .ie domain — brand words placed entirely in DNS labels
- **Detection:** Alert when 'account.microsoft' or 'signin' appear as DNS labels under a non-Microsoft registrable domain
- **Source:** phishunt.io — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1005 — Microsoft 365 (passwordless / Entra ID)

```text
http://admin.foroshgahma.com/rfp/proposal/shared/microsoft_passwordless_1787664630667.html
```

- **Domain:** `admin.foroshgahma.com`
- **Technique:** Static HTML credential-harvest page on a compromised host, RFP/proposal-sharing lure, epoch-ms filename
- **Detection:** Hunt web proxy logs for URLs matching 'microsoft_passwordless_[0-9]{13}\.html' and for /rfp/proposal/shared/ paths on unfamiliar hosts
- **Source:** phishunt.io — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1006 — Microsoft 365

```text
https://objectstorage.us-phoenix-1.oraclecloud.com/n/axganqadk0hk/b/bucket-20261109-1305/o/index1880353.htm
```

- **Domain:** `objectstorage.us-phoenix-1.oraclecloud.com`
- **Technique:** Microsoft 365 outage (incident EX1550543) lure — credential page hosted in an attacker-controlled Oracle Cloud object-storage bucket, reached via SendGrid click-tracking redirect
- **Detection:** Alert on Oracle Cloud objectstorage URLs ending in .htm/.html from email links; pivot on bucket namespace 'axganqadk0hk' and bucket name pattern 'bucket-YYYYMMDD-HHMM'
- **Source:** Cofense Intelligence (Flash Alert ATR 426633) — https://cofense.com/blog/flash-alert-weaponizing-the-november-2026-microsoft-outage
- **Status:** active
- **First seen:** 2026-11-16

### mfs-1007 — Microsoft 365 / Entra ID

```text
https://microwindow-e9fvg7ahe0cxf6a6.z02.azurefd.net
```

- **Domain:** `microwindow-e9fvg7ahe0cxf6a6.z02.azurefd.net`
- **Technique:** Sneaky2FA AiTM reverse-proxy sign-in page hosted on Azure Front Door, reached via abused ActiveCampaign tracking links; steals post-MFA session cookies
- **Detection:** Azure Front Door default hostnames (*.azurefd.net) rendering a Microsoft sign-in form are never legitimate — alert on 'microsoft'-themed strings in *.azurefd.net SNI and on Entra sign-ins where one session ID is reused from multiple ASNs
- **Source:** KnowBe4 ThreatLabs — https://x.com/Kb4Threatlabs/status/2115375353158136270
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1008 — Microsoft 365 / Entra ID

```text
https://xn--smarktt-y0a.net/connect/
```

- **Domain:** `xn--smarktt-y0a.net`
- **Technique:** IDN/punycode homoglyph domain hosting a Sneaky2FA AiTM fake Microsoft login at /connect/
- **Detection:** Flag any xn-- (punycode) hostname serving a Microsoft-branded login; block xn--* domains not on an allowlist at the egress proxy
- **Source:** KnowBe4 ThreatLabs — https://x.com/Kb4Threatlabs/status/2115375353158136270
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1009 — Microsoft 365 / Entra ID

```text
https://scontitech.emlnk9.com/lt.php
```

- **Domain:** `scontitech.emlnk9.com`
- **Technique:** Abused ActiveCampaign email-marketing click-tracker used as the first hop redirecting to the Sneaky2FA fake Microsoft sign-in page
- **Detection:** Hunt inbound mail and proxy logs for '/lt.php' on *.emlnk*.com or *.activehosted.com tracker hosts; correlate with a Microsoft-branded landing page in the same session
- **Source:** KnowBe4 ThreatLabs — https://x.com/Kb4Threatlabs/status/2115375353158136270
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1010 — Microsoft 365 / Entra ID

```text
https://scontitech.activehosted.com/lt.php
```

- **Domain:** `scontitech.activehosted.com`
- **Technique:** Second abused ActiveCampaign tracking hostname for the same Sneaky2FA AiTM chain
- **Detection:** Pivot on the 'scontitech' account label across ActiveCampaign tracker domains; block both emlnk9.com and activehosted.com variants together
- **Source:** KnowBe4 ThreatLabs — https://x.com/Kb4Threatlabs/status/2115375353158136270
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1016 — Microsoft 365

```text
https://okmjoqzhle.klavontrix.com
```

- **Domain:** `okmjoqzhle.klavontrix.com`
- **Technique:** Multi-hop redirector in Microsoft 365 outage (EX1550543) lure chain leading to cloned Entra ID sign-in page
- **Detection:** Hunt EmailUrlInfo/UrlClickEvents for any *.klavontrix.com host; random 10-char lowercase subdomain + newly registered parent domain is the pattern
- **Source:** Cyber Security News (Microsoft Threat Intelligence campaign reporting) — https://cybersecuritynews.com/hackers-impersonate-microsoft-exchange/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1017 — Microsoft 365

```text
https://klavontrix.com
```

- **Domain:** `klavontrix.com`
- **Technique:** Redirect/phishing parent domain used in Exchange Online outage credential-harvest campaign
- **Detection:** Block the apex and all subdomains; alert on first-seen DNS resolution for domains registered <30 days referenced in outage-themed mail
- **Source:** Cyber Security News (Microsoft Threat Intelligence campaign reporting) — https://cybersecuritynews.com/hackers-impersonate-microsoft-exchange/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1018 — Microsoft 365

```text
https://uoowsdiftk.mivorantul.com
```

- **Domain:** `uoowsdiftk.mivorantul.com`
- **Technique:** Random-subdomain redirector hop between SendGrid click-tracking link and fake Microsoft sign-in page
- **Detection:** Regex on URL host ^[a-z]{10}\.[a-z]+\.com$ seen in UrlClickEvents within minutes of a mail whose subject starts "Outage -"
- **Source:** Cyber Security News (Microsoft Threat Intelligence campaign reporting) — https://cybersecuritynews.com/hackers-impersonate-microsoft-exchange/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1019 — Microsoft 365

```text
https://app.naturekojamibaramet.cyou/r/cloupriv/?token=
```

- **Domain:** `app.naturekojamibaramet.cyou`
- **Technique:** Tokenized per-recipient redirect (/r/cloupriv/?token=) fronting the Microsoft credential-harvest page
- **Detection:** Alert on outbound GET to any host with URI path /r/cloupriv/ or on .cyou TLD traffic from managed endpoints
- **Source:** Cyber Security News (Microsoft Threat Intelligence campaign reporting) — https://cybersecuritynews.com/hackers-impersonate-microsoft-exchange/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1020 — Microsoft 365

```text
https://naturekojamibaramet.cyou
```

- **Domain:** `naturekojamibaramet.cyou`
- **Technique:** Phishing apex domain (nonsense-word DGA-style label on cheap .cyou TLD) in outage-lure chain
- **Detection:** Baseline-block .cyou at the proxy; nonsense long single-label domains are near-zero legitimate business traffic
- **Source:** Cyber Security News (Microsoft Threat Intelligence campaign reporting) — https://cybersecuritynews.com/hackers-impersonate-microsoft-exchange/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1021 — Microsoft 365

```text
https://businessexperience.cfd/common?key=
```

- **Domain:** `businessexperience.cfd`
- **Technique:** Fake Microsoft /common sign-in endpoint with per-victim ?key= parameter (mimics Entra ID common tenant path)
- **Detection:** Hunt for non-Microsoft hosts serving a URI path of /common with a key= query string; .cfd TLD is a known phish-mail favorite
- **Source:** Cyber Security News (Microsoft Threat Intelligence campaign reporting) — https://cybersecuritynews.com/hackers-impersonate-microsoft-exchange/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1022 — Microsoft 365

```text
https://click.newbooker.com
```

- **Domain:** `click.newbooker.com`
- **Technique:** Attacker-controlled click-tracking redirector on a campaign sender domain (outage-restore lure)
- **Detection:** Block all *.newbooker.com; correlate UrlClickEvents against sender domains moments-notice.com / planetmaison.com / newbooker.com
- **Source:** Cyber Security News (Microsoft Threat Intelligence campaign reporting) — https://cybersecuritynews.com/hackers-impersonate-microsoft-exchange/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1023 — Microsoft 365

```text
https://em.planetmaison.com
```

- **Domain:** `em.planetmaison.com`
- **Technique:** Mail/link subdomain on attacker sender domain used to relay victims to the spoofed Microsoft 365 login
- **Detection:** Wildcard-block *.planetmaison.com; flag em.* and url<digits>.* subdomains on freshly registered sender domains
- **Source:** Cyber Security News (Microsoft Threat Intelligence campaign reporting) — https://cybersecuritynews.com/hackers-impersonate-microsoft-exchange/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1024 — Microsoft 365

```text
https://url2830.planetmaison.com
```

- **Domain:** `url2830.planetmaison.com`
- **Technique:** Numbered SendGrid-style click-tracking host redirecting to the Microsoft credential-harvest page
- **Detection:** Regex host ^url\d{3,5}\.[a-z]+\.com$ in EmailUrlInfo — same template as url7489.newbooker.com from the same campaign
- **Source:** Cyber Security News (Microsoft Threat Intelligence campaign reporting) — https://cybersecuritynews.com/hackers-impersonate-microsoft-exchange/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1025 — Microsoft 365 / Entra ID

```text
http://login.microsoftonline.rcm-portal.at
```

- **Domain:** `login.microsoftonline.rcm-portal.at`
- **Technique:** Subdomain-prefix typosquat — 'login.microsoftonline' placed as a subdomain label on an attacker-owned .at domain to fake the real sign-in host
- **Detection:** Alert on DNS/proxy requests where 'microsoftonline' appears in any label other than the registrable domain (i.e. not *.microsoftonline.com)
- **Source:** Phishunt (Microsoft tracker) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-20

### mfs-1026 — Microsoft 365 / Entra ID

```text
http://login.microsoftonline.bamboohr.app
```

- **Domain:** `login.microsoftonline.bamboohr.app`
- **Technique:** Subdomain-prefix typosquat abusing a lookalike HR-SaaS domain (bamboohr.app) to host a fake Entra sign-in page
- **Detection:** Hunt proxy logs for hostnames matching 'login.microsoftonline.*' where the eTLD+1 is not microsoftonline.com; also flag HR/payroll-branded domains serving Microsoft login HTML
- **Source:** OpenPhish (via Phishunt) — https://phishunt.io/source/openphish/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1027 — Microsoft 365

```text
https://login.m-microsoft.com
```

- **Domain:** `login.m-microsoft.com`
- **Technique:** Typosquat / hyphen-insertion lookalike domain hosting a cloned Microsoft credential-harvesting login form
- **Detection:** Regex newly-registered domains for ^(m|rn|rnicro|micr0|m-)microsoft\. and correlate with Microsoft-branded favicon/logo hashes in urlscan
- **Source:** Phishunt (Microsoft tracker) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-20

### mfs-1028 — Microsoft 365 / Copilot

```text
https://copilot.m365cloud-microsoft.com
```

- **Domain:** `copilot.m365cloud-microsoft.com`
- **Technique:** Copilot-themed lure on a 'm365cloud-microsoft' combosquat domain leading to a fake Microsoft sign-in page
- **Detection:** Block/alert on any non-Microsoft-owned domain containing both 'm365' or 'copilot' and 'microsoft'; watch for Copilot-branded doc-share lures
- **Source:** Phishunt (Microsoft tracker) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-20

### mfs-1029 — Microsoft Outlook / Exchange Online

```text
https://outlookquarantinenotice.com
```

- **Domain:** `outlookquarantinenotice.com`
- **Technique:** Fake Exchange Online quarantine-digest notification driving victims to an Outlook credential-capture page
- **Detection:** Flag inbound mail whose quarantine-digest links do not resolve to quarantine@messaging.microsoft.com infrastructure; block 'outlook*quarantine*' domains
- **Source:** Phishunt (Microsoft tracker) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-20

### mfs-1030 — Microsoft Hotmail / Live

```text
https://hotmail666.com
```

- **Domain:** `hotmail666.com`
- **Technique:** Brandjacked Hotmail apex domain fronting credential-harvesting subdomains (api./usdt.)
- **Detection:** Resolve and block the apex plus wildcard subdomains; alert on any 'hotmail'-containing domain not under hotmail.com/live.com
- **Source:** Phishunt (Microsoft tracker) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-20

### mfs-1031 — Microsoft 365 / SharePoint

```text
https://9l2v3vupv5.synerghylnksloads.cfd/l/CqCFCeikrUA
```

- **Domain:** `9l2v3vupv5.synerghylnksloads.cfd`
- **Technique:** Device-code OAuth phishing — HTML/SVG attachment redirector to a verification gate and counterfeit SharePoint workspace that feeds the real login.microsoftonline.com/common/oauth2/deviceauth flow
- **Detection:** Alert on Entra ID sign-in logs with authenticationProtocol=deviceCode from unexpected clients/geo; block random-10-char subdomains on .cfd/.sbs
- **Source:** Hornetsecurity Threat Intelligence Lab — https://www.hornetsecurity.com/en/blog/microsoft-365-device-code-phishing/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1032 — Microsoft 365 / SharePoint

```text
https://tgg5rqrdcb.synerghylnksloads.cfd
```

- **Domain:** `tgg5rqrdcb.synerghylnksloads.cfd`
- **Technique:** Device-code OAuth phishing infrastructure (second host on the same .cfd lure domain)
- **Detection:** Pivot on the registrable domain synerghylnksloads.cfd and block wildcard; hunt HTML attachments with repeating-key XOR / substituted-Base64 fragments
- **Source:** Hornetsecurity Threat Intelligence Lab — https://www.hornetsecurity.com/en/blog/microsoft-365-device-code-phishing/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1033 — Microsoft 365 / SharePoint

```text
https://ngjedt0xrv.promtateusachorloadscorp.sbs
```

- **Domain:** `ngjedt0xrv.promtateusachorloadscorp.sbs`
- **Technique:** Payment-themed document lure host in the device-code OAuth phishing chain to Microsoft sign-in
- **Detection:** Block .sbs/.cfd newly-registered domains with random alphanumeric subdomains serving /l/<token> redirect paths
- **Source:** Hornetsecurity Threat Intelligence Lab — https://www.hornetsecurity.com/en/blog/microsoft-365-device-code-phishing/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1034 — Microsoft 365

```text
https://5txpm30dqe.krointechbillpaycheckingusalexingto.sbs
```

- **Domain:** `5txpm30dqe.krointechbillpaycheckingusalexingto.sbs`
- **Technique:** Billing/invoice-themed lure host in the same device-code phishing cluster targeting M365 token issuance
- **Detection:** Correlate mail-click telemetry to .sbs hosts followed within minutes by a deviceCode sign-in event for the same user
- **Source:** Hornetsecurity Threat Intelligence Lab — https://www.hornetsecurity.com/en/blog/microsoft-365-device-code-phishing/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1035 — Microsoft 365 / SharePoint

```text
https://base-hub-yw7q.p-xxorevv8.workers.dev/l/taaeR_gygko
```

- **Domain:** `base-hub-yw7q.p-xxorevv8.workers.dev`
- **Technique:** Cloudflare Workers-hosted redirector (payment-advice variant) into the Microsoft device-code consent flow
- **Detection:** Treat *.workers.dev with /l/<token> paths as high-risk redirectors; block unapproved workers.dev subdomains at the proxy
- **Source:** Hornetsecurity Threat Intelligence Lab — https://www.hornetsecurity.com/en/blog/microsoft-365-device-code-phishing/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1036 — Microsoft 365

```text
https://security-awareness.microsoft365.studio
```

- **Domain:** `security-awareness.microsoft365.studio`
- **Technique:** Brand-suffix lookalike domain on .studio TLD posing as a Microsoft 365 security-awareness portal to harvest credentials
- **Detection:** Alert on DNS/proxy requests to any registrable domain containing 'microsoft365' outside microsoft.com/microsoftonline.com; flag newly registered .studio/.site/.live TLDs with Microsoft brand strings
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-23

### mfs-1037 — Microsoft Outlook

```text
https://outlook-notifications.com
```

- **Domain:** `outlook-notifications.com`
- **Technique:** Typosquat/brand-impersonation domain mimicking Outlook mailbox notification alerts (quarantine/held-mail lure)
- **Detection:** Hunt mail URLs matching /outlook[-_.](notification|alert|quarantine|verify)/ in Defender for Office 365 UrlClickEvents; low-reputation domain with Outlook favicon
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1038 — Microsoft

```text
https://microsofth.com
```

- **Domain:** `microsofth.com`
- **Technique:** Typosquat apex domain (extra 'h' after microsoft) fronting a wildcard-subdomain Microsoft credential-phishing cluster
- **Detection:** Block the whole zone, not single hosts — alert on any DNS resolution for *.microsofth.com; detect Levenshtein distance 1 from 'microsoft.com' in egress SNI
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1039 — Microsoft Defender SmartScreen

```text
https://smartscreen.microsofth.com
```

- **Domain:** `smartscreen.microsofth.com`
- **Technique:** Typosquat subdomain abusing a Microsoft security-product name to make the phishing lure look like a safety warning
- **Detection:** Flag hostnames where a Microsoft product label (smartscreen/defender) is the subdomain of a non-Microsoft registrable domain
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1040 — Microsoft Rewards

```text
https://rewardsplatform.microsofth.com
```

- **Domain:** `rewardsplatform.microsofth.com`
- **Technique:** Typosquat subdomain using a Microsoft Rewards incentive lure to funnel victims to a Microsoft account sign-in
- **Detection:** Correlate 'rewards' + Microsoft brand token in hostname with first-seen-domain age under 30 days
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1041 — Microsoft

```text
https://random.microsofth.com
```

- **Domain:** `random.microsofth.com`
- **Technique:** Wildcard/catch-all subdomain on the microsofth.com typosquat cluster, indicating per-victim hostname generation
- **Detection:** Wildcard DNS on a brand typosquat is the tell — resolve two nonsense labels under the zone; identical A records confirm catch-all phishing infrastructure
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1042 — Microsoft

```text
https://mp.microsofth.com
```

- **Domain:** `mp.microsofth.com`
- **Technique:** Short-label subdomain on the microsofth.com typosquat cluster hosting Microsoft sign-in content
- **Detection:** Include in the *.microsofth.com zone block; alert on TLS certificates issued to microsofth.com in CT log monitoring
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1043 — Microsoft Learn

```text
https://learn.microsofth.com
```

- **Domain:** `learn.microsofth.com`
- **Technique:** Typosquat subdomain cloning the Microsoft Learn hostname pattern to lend legitimacy before a credential prompt
- **Detection:** Hunt for hostnames reusing real Microsoft subdomain labels (learn/docs/support) under non-Microsoft parent domains
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1044 — Microsoft

```text
https://hostmaster.microsofth.com
```

- **Domain:** `hostmaster.microsofth.com`
- **Technique:** Infrastructure-style subdomain on the microsofth.com typosquat cluster
- **Detection:** Enumerate CT logs and passive DNS for all microsofth.com subdomains and block the zone wholesale
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1045 — Microsoft Outlook

```text
https://email.microsofth.com
```

- **Domain:** `email.microsofth.com`
- **Technique:** Typosquat subdomain presenting a webmail/Outlook sign-in to harvest Microsoft 365 credentials
- **Detection:** Alert on webmail-themed subdomains ('email','mail','webmail','owa') under brand-typosquat parent domains
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1046 — Microsoft OneDrive

```text
https://packaging.onedrive.business
```

- **Domain:** `packaging.onedrive.business`
- **Technique:** Brand-as-domain abuse — 'onedrive' registered as the second-level label under .business to fake a OneDrive for Business file-share sign-in
- **Detection:** Flag any registrable domain whose second-level label is exactly a Microsoft product name (onedrive/sharepoint/office365) on a non-Microsoft TLD; OneDrive file-share lures should only resolve to *.sharepoint.com or onedrive.live.com
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1047 — Microsoft Entra ID

```text
https://login.microsoftonline.xrb.okx.mybluehost.me
```

- **Domain:** `login.microsoftonline.xrb.okx.mybluehost.me`
- **Technique:** Subdomain-prefix spoof placing 'login.microsoftonline' in front of a compromised/abused mybluehost.me shared-hosting domain
- **Detection:** Regex egress DNS/SNI for 'login\.microsoftonline' NOT followed by '\.com$' — the real host is only login.microsoftonline.com; also blanket-flag *.mybluehost.me in mail URLs
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-20

### mfs-1048 — Microsoft Entra ID

```text
https://mail.login.microsoftonline.xrb.okx.mybluehost.me
```

- **Domain:** `mail.login.microsoftonline.xrb.okx.mybluehost.me`
- **Technique:** Deep-nested subdomain spoof ('mail.login.microsoftonline.*') on abused mybluehost.me hosting, targeting Outlook/Exchange sign-in
- **Detection:** Count labels before the registrable domain — 5+ labels embedding Microsoft brand tokens on consumer shared hosting is near-exclusively phishing; block the full xrb.okx.mybluehost.me branch
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-20

### mfs-1049 — Microsoft 365

```text
http://microsoftsignin.azurewebsites.net/
```

- **Domain:** `microsoftsignin.azurewebsites.net`
- **Technique:** Credential-harvest sign-in clone hosted on abused Azure App Service (*.azurewebsites.net) so the page inherits a Microsoft-owned TLS cert and domain
- **Detection:** Alert on proxy/DNS traffic to *.azurewebsites.net hostnames containing microsoft/signin/login/m365 that are not in your own App Service inventory — legit tenants almost never sign in via azurewebsites.net
- **Source:** OpenPhish (public feed) — https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt
- **Status:** active
- **First seen:** 2026-11-23

### mfs-1050 — Microsoft Outlook

```text
https://outlookmails.de
```

- **Domain:** `outlookmails.de`
- **Technique:** Typosquat/lookalike domain serving a fake Outlook webmail UI (urlscan title "mail.outlookmails.de - mail UI") for credential capture
- **Detection:** Hunt DNS/HTTP for *outlookmail*.<ccTLD> registrations and for autodiscover./autoconfig. subdomains on non-Microsoft apex domains — the actor stood both up to look like a real mail tenant
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-23

### mfs-1051 — Microsoft Outlook

```text
https://mail.outlookmails.de
```

- **Domain:** `mail.outlookmails.de`
- **Technique:** Fake Outlook webmail login host on the outlookmails.de lookalike apex
- **Detection:** Block the apex and all subdomains; flag Outlook-branded logon pages whose host does not end in outlook.com/office.com/microsoftonline.com
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-23

### mfs-1052 — Microsoft Outlook

```text
https://outlook-silk-nine.vercel.app
```

- **Domain:** `outlook-silk-nine.vercel.app`
- **Technique:** Free-PaaS-hosted Outlook sign-in clone on Vercel (disposable *.vercel.app subdomain, instant HTTPS)
- **Detection:** Alert on first-seen *.vercel.app / *.netlify.app / *.pages.dev hostnames whose label matches outlook|office|microsoft|onedrive|sharepoint|hotmail; these are near-100% phishing in enterprise traffic
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-23

### mfs-1053 — Microsoft 365 (billing/licensing lure)

```text
https://jsqnjzyg.login.microsoftonline-billing-verification-secured-help.161-35-102-243.cpanel.site
```

- **Domain:** `jsqnjzyg.login.microsoftonline-billing-verification-secured-help.161-35-102-243.cpanel.site`
- **Technique:** Deceptive-subdomain chain on a cPanel default hostname — random 8-char label + 'login.microsoftonline-billing-verification-secured-help' prefixed onto *.cpanel.site so the visible left-hand side reads as Microsoft
- **Detection:** Regex DNS/TLS SNI and proxy logs for hosts matching microsoftonline-[a-z-]+\..*\.cpanel\.site, and for any FQDN with >4 labels containing 'login.microsoftonline' that does not terminate in microsoftonline.com; CT-log monitor cpanel.site certs
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-23

### mfs-1054 — Microsoft 365 (billing/licensing lure)

```text
https://test.jsqnjzyg.login.microsoftonline-billing-verification-secured-help.161-35-102-243.cpanel.site
```

- **Domain:** `test.jsqnjzyg.login.microsoftonline-billing-verification-secured-help.161-35-102-243.cpanel.site`
- **Technique:** Staging/'test' sibling of the same cPanel deceptive-subdomain kit — same IP-named cpanel.site host, indicating an active kit under development
- **Detection:** Wildcard-block *.microsoftonline-billing-verification-secured-help.*.cpanel.site; treat 'test.' siblings on known phish hosts as pre-launch IOCs and pre-emptively blocklist the parent
- **Source:** Phishunt — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-23

### mfs-1055 — Microsoft Teams

```text
http://msteamsjoinmeetinginvite.online
```

- **Domain:** `msteamsjoinmeetinginvite.online`
- **Technique:** Teams meeting-invite typosquat used as a credential/consent lure landing page (bulk-registered .online cluster)
- **Detection:** Hunt newly-registered domains matching (ms)?teams.*(join|meeting|invite) on .online/.site/.cloud; Teams join links should only resolve to teams.microsoft.com or teams.live.com
- **Source:** TweetFeed (@patialavii on X) — https://x.com/patialavii/status/2123244865743909211
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1056 — Microsoft Teams

```text
http://msteamsjoinmeetinginvites.online
```

- **Domain:** `msteamsjoinmeetinginvites.online`
- **Technique:** Plural variant in the same bulk-registered Teams-invite typosquat cluster
- **Detection:** Pivot on the registrar/NS/IP of the msteams*.online cluster and blocklist the whole set, not just the reported FQDN
- **Source:** TweetFeed (@patialavii on X) — https://x.com/patialavii/status/2123244865743909211
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1057 — Microsoft Teams

```text
http://msteamsmeetings.online
```

- **Domain:** `msteamsmeetings.online`
- **Technique:** Teams-meeting typosquat in the same cluster; urlscan shows it currently serving a registrar default page, i.e. staged infrastructure not yet weaponised
- **Detection:** Blocklist on registration rather than on content — parked lookalikes in an active cluster flip to live phish pages within days; monitor for first non-parked HTTP response
- **Source:** TweetFeed (@patialavii on X) — https://x.com/patialavii/status/2123244865743909211
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1061 — Microsoft Outlook

```text
https://download-outlook.com
```

- **Domain:** `download-outlook.com`
- **Technique:** Newly registered combosquat domain hosting fake Outlook sign-in / client download lure
- **Detection:** Alert on newly-observed domains matching /(^|[.-])(download|get|install)-?outlook/ in proxy logs
- **Source:** phishunt.io — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-23

### mfs-1062 — Microsoft 365

```text
https://mylogin-microsoftonline.com
```

- **Domain:** `mylogin-microsoftonline.com`
- **Technique:** Typosquat of login.microsoftonline.com used as credential-harvesting portal
- **Detection:** Hunt HTTP POSTs to any registrable domain containing 'microsoftonline' that is not microsoftonline.com
- **Source:** phishunt.io — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-23

### mfs-1063 — OneDrive / SharePoint

```text
https://onedrivesharepointopenspacepresentationdocuments832778328.autos
```

- **Domain:** `onedrivesharepointopenspacepresentationdocuments832778328.autos`
- **Technique:** Long-string keyword-stuffed lure domain on cheap .autos TLD impersonating a shared document
- **Detection:** Flag DNS resolutions to hosts >50 chars containing both 'onedrive' and 'sharepoint'
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-23

### mfs-1064 — Microsoft OneDrive

```text
https://onedrive-document-share.com
```

- **Domain:** `onedrive-document-share.com`
- **Technique:** Combosquat domain serving fake 'shared document' OneDrive sign-in page
- **Detection:** Block newly registered domains combining 'onedrive' with document/share keywords
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-23

### mfs-1065 — Microsoft Teams

```text
https://microsofteamsetup.top
```

- **Domain:** `microsofteamsetup.top`
- **Technique:** Typosquat (microsoft+teams/team-setup) on .top TLD for Teams meeting-join credential lure
- **Detection:** Hunt .top/.live/.shop registrations containing 'microsoft' + 'team'
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-23

### mfs-1066 — Microsoft 365

```text
https://microsoft365-app.com
```

- **Domain:** `microsoft365-app.com`
- **Technique:** Brand-impersonation domain posing as an official Microsoft 365 app portal
- **Detection:** Deny-list non-Microsoft registrable domains containing 'microsoft365'
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-23

### mfs-1067 — Microsoft 365

```text
https://microsoft-365-user-auth-2-access-private-files.live
```

- **Domain:** `microsoft-365-user-auth-2-access-private-files.live`
- **Technique:** Keyword-stuffed auth-themed lure domain on .live TLD prompting M365 sign-in for 'private files'
- **Detection:** Alert on hostnames containing 'auth' plus 'microsoft' on .live/.autos/.cfd TLDs
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-23

### mfs-1068 — Microsoft Outlook

```text
https://outlooks.life
```

- **Domain:** `outlooks.life`
- **Technique:** Pluralized typosquat of Outlook on novelty .life TLD
- **Detection:** Hunt pluralized brand typosquats (outlooks, microsofts, hotmails) across all TLDs
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1069 — Microsoft Outlook

```text
https://outlookmc.com
```

- **Domain:** `outlookmc.com`
- **Technique:** Short-suffix typosquat domain used for Outlook webmail credential capture
- **Detection:** Flag 2-letter-suffix brand variants (outlookmc, hotmailmc) registered within 30 days
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1070 — Microsoft Outlook

```text
https://outlook-maill.com
```

- **Domain:** `outlook-maill.com`
- **Technique:** Doubled-letter typosquat ('maill') for Outlook mail sign-in page
- **Detection:** Regex proxy logs for repeated-character brand misspellings: mai?ll, hotmaill, outlookk
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1071 — Microsoft Outlook

```text
https://out1ook.vip
```

- **Domain:** `out1ook.vip`
- **Technique:** Homoglyph typosquat substituting digit 1 for letter l in 'outlook'
- **Detection:** Normalize 1/l and 0/o in hostnames before brand matching; alert on digit-substituted brands
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1072 — Microsoft OneDrive

```text
https://onedrivedoc.net
```

- **Domain:** `onedrivedoc.net`
- **Technique:** Combosquat domain hosting fake OneDrive document-preview credential page
- **Detection:** Block 'onedrive'+'doc' domain combinations not owned by Microsoft
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1073 — Microsoft Office 365

```text
https://office365msangelacmcmahonsolicitormicrosoft.com
```

- **Domain:** `office365msangelacmcmahonsolicitormicrosoft.com`
- **Technique:** Victim-specific combosquat embedding a target law firm's name with Office 365 branding
- **Detection:** Alert when a newly registered domain contains both your organization name and 'office365' or 'microsoft'
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1074 — Microsoft

```text
https://microsoftrnail.com
```

- **Domain:** `microsoftrnail.com`
- **Technique:** Homoglyph typosquat using 'rn' to mimic 'm' in microsoftmail
- **Detection:** Hunt rn→m and vv→w homoglyph substitutions in domains containing 'microsoft'
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1075 — Microsoft 365

```text
https://microsoftpdf.com
```

- **Domain:** `microsoftpdf.com`
- **Technique:** Brand combosquat used for fake PDF/document-viewer sign-in prompts
- **Detection:** Flag document-keyword + 'microsoft' domains referred from email link clicks
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1076 — Microsoft 365

```text
https://microsoftonline.dog
```

- **Domain:** `microsoftonline.dog`
- **Technique:** Exact brand string 'microsoftonline' on an unrelated novelty TLD
- **Detection:** Block the exact SLD 'microsoftonline' on any TLD other than .com
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1077 — Microsoft

```text
https://microsoft72000.com
```

- **Domain:** `microsoft72000.com`
- **Technique:** Numeric-suffix brand impersonation domain (randomized registration pattern)
- **Detection:** Hunt 'microsoft' followed by 3+ digits in newly registered domains
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1078 — Microsoft Outlook

```text
https://m-outlook.com
```

- **Domain:** `m-outlook.com`
- **Technique:** Prefix-hyphen typosquat posing as mobile Outlook sign-in
- **Detection:** Alert on single-letter-prefix brand variants: m-outlook, m-microsoft, o-office365
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1079 — Microsoft Hotmail / Live

```text
https://hotmailmc.org
```

- **Domain:** `hotmailmc.org`
- **Technique:** Typosquat domain targeting legacy Hotmail/Live account holders
- **Detection:** Flag any non-Microsoft registrable domain containing 'hotmail'
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-22

### mfs-1080 — Microsoft Outlook

```text
https://outlookmc.org
```

- **Domain:** `outlookmc.org`
- **Technique:** Sibling TLD registration of the outlookmc typosquat cluster
- **Detection:** When one brand typosquat is found, sweep the same SLD across .com/.org/.net/.info
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1081 — Microsoft Outlook

```text
https://outlook-mall.com
```

- **Domain:** `outlook-mall.com`
- **Technique:** Character-swap typosquat ('mall' for 'mail') hosting Outlook sign-in clone
- **Detection:** Fuzzy-match hostnames at Levenshtein distance 1 from 'outlook-mail'
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1082 — Microsoft Outlook

```text
https://outlook-email.com
```

- **Domain:** `outlook-email.com`
- **Technique:** Generic combosquat domain used as Outlook webmail credential portal
- **Detection:** Block 'outlook' + mail/email/webmail combosquats at the DNS layer
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1083 — Microsoft Outlook

```text
https://outlook-account.com
```

- **Domain:** `outlook-account.com`
- **Technique:** Account-verification themed combosquat for credential harvesting
- **Detection:** Alert on 'account'/'verify'/'secure' paired with Microsoft brand tokens in new domains
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1084 — Microsoft OneDrive

```text
https://onedrive-doc.com
```

- **Domain:** `onedrive-doc.com`
- **Technique:** Shared-document lure domain impersonating OneDrive file access
- **Detection:** Hunt first-time-seen domains with 'onedrive' token and short document suffixes
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1085 — Microsoft 365

```text
https://microsoftconnectportal.com
```

- **Domain:** `microsoftconnectportal.com`
- **Technique:** Fake 'Microsoft Connect' corporate portal collecting Entra ID credentials
- **Detection:** Flag 'portal'/'connect' + 'microsoft' domains not resolving to Microsoft ASNs
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1086 — Microsoft

```text
https://microsoft-en.live
```

- **Domain:** `microsoft-en.live`
- **Technique:** Locale-suffix brand impersonation domain on .live TLD
- **Detection:** Alert on 'microsoft-<2-letter locale>' patterns across cheap TLDs
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1087 — Microsoft

```text
https://securite-microsoft.com
```

- **Domain:** `securite-microsoft.com`
- **Technique:** French-language security-alert combosquat for credential phishing
- **Detection:** Hunt localized security words (securite, seguridad, sicherheit) paired with 'microsoft'
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-20

### mfs-1088 — Microsoft Outlook

```text
https://outlookstart.shop
```

- **Domain:** `outlookstart.shop`
- **Technique:** Brand combosquat on commerce TLD hosting Outlook sign-in clone
- **Detection:** Treat Microsoft brand tokens on .shop/.store/.sbs/.cfd as high-risk by default
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-20

### mfs-1089 — Microsoft Outlook

```text
https://outlook-serma.com
```

- **Domain:** `outlook-serma.com`
- **Technique:** Organization-targeted combosquat pairing Outlook with a victim-brand token
- **Detection:** Monitor newly registered 'outlook-<yourorg>' and '<yourorg>-outlook' permutations
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-20

### mfs-1090 — Microsoft

```text
https://microsofts.pro
```

- **Domain:** `microsofts.pro`
- **Technique:** Pluralized brand typosquat on .pro TLD
- **Detection:** Block SLD 'microsofts' on every TLD; it is never legitimate
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-20

### mfs-1091 — Microsoft 365

```text
https://microsoftonline-ms.com
```

- **Domain:** `microsoftonline-ms.com`
- **Technique:** Suffix-appended typosquat of microsoftonline.com for M365 sign-in capture
- **Detection:** Hunt 'microsoftonline-*' and '*-microsoftonline' registrable domains
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-20

### mfs-1092 — Microsoft / Copilot

```text
https://microsoftaideveloper.com
```

- **Domain:** `microsoftaideveloper.com`
- **Technique:** AI/Copilot-themed brand impersonation domain luring developer sign-ins
- **Detection:** Flag 'microsoft' + ai/copilot/developer token combinations in new registrations
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-20

### mfs-1093 — Microsoft 365

```text
https://microsoft364.org
```

- **Domain:** `microsoft364.org`
- **Technique:** Digit-shift typosquat of 'microsoft365' (364 for 365)
- **Detection:** Generate digit-shift variants of 365 (364/366/3665) and block proactively
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-20

### mfs-1094 — Microsoft 365

```text
https://sync-microsoft.online
```

- **Domain:** `sync-microsoft.online`
- **Technique:** Mailbox 'sync required' themed combosquat on .online TLD
- **Detection:** Alert on sync/update/migrate verbs paired with 'microsoft' in first-seen domains
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1095 — Microsoft Hotmail / Live

```text
https://sarahspledgerlakecamp-hotmail.com
```

- **Domain:** `sarahspledgerlakecamp-hotmail.com`
- **Technique:** Victim-organization combosquat appending '-hotmail' to a target name
- **Detection:** Monitor '<yourorg>-hotmail' / '<yourorg>-outlook' registrations via CT logs and WHOIS feeds
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1096 — Microsoft Outlook

```text
https://outlookledger.com
```

- **Domain:** `outlookledger.com`
- **Technique:** Finance-themed Outlook combosquat used for invoice/payment credential lures
- **Detection:** Hunt 'outlook' paired with finance tokens (ledger, invoice, payment, statement)
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1097 — Microsoft Outlook

```text
https://outlooklandscapes.info
```

- **Domain:** `outlooklandscapes.info`
- **Technique:** Innocuous-looking Outlook combosquat on .info TLD used as sign-in host
- **Detection:** Flag brand tokens on .info/.click/.cfd regardless of the surrounding words
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1098 — Microsoft Outlook

```text
https://outlookdemo.info
```

- **Domain:** `outlookdemo.info`
- **Technique:** 'Demo'-labelled staging domain for an Outlook credential-harvesting kit
- **Detection:** Hunt demo/test/staging + brand token domains; kit operators often leave them live
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1099 — Microsoft OneDrive

```text
https://onedrivetigerp.click
```

- **Domain:** `onedrivetigerp.click`
- **Technique:** Random-suffix OneDrive combosquat on .click TLD
- **Detection:** Block all Microsoft brand tokens on .click; near-zero legitimate use
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1100 — Microsoft OneDrive

```text
https://onedrive-docs.com
```

- **Domain:** `onedrive-docs.com`
- **Technique:** Shared-document lure combosquat for OneDrive sign-in capture
- **Detection:** Deny-list onedrive-doc/onedrive-docs/onedrivedoc permutations across TLDs
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1101 — Microsoft

```text
https://microsoftwera.com
```

- **Domain:** `microsoftwera.com`
- **Technique:** Random-token brand impersonation domain from a bulk-registration cluster
- **Detection:** Cluster new 'microsoft<random>' domains by registrar and nameserver to catch the whole batch
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1102 — Microsoft

```text
https://microsoftrecover.com
```

- **Domain:** `microsoftrecover.com`
- **Technique:** Account-recovery themed combosquat harvesting credentials and MFA codes
- **Detection:** Alert on recover/reset/unlock verbs with 'microsoft' in newly seen hostnames
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1103 — Microsoft

```text
https://microsoft-mentors.com
```

- **Domain:** `microsoft-mentors.com`
- **Technique:** Fake Microsoft programme/partner site fronting an M365 sign-in page
- **Detection:** Flag 'microsoft-<word>.com' registrations outside Microsoft's registrar accounts
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1104 — Microsoft 365 / Entra ID

```text
https://microsoft-auth.online
```

- **Domain:** `microsoft-auth.online`
- **Technique:** Explicit auth-themed combosquat impersonating Entra ID sign-in
- **Detection:** High-fidelity rule: any host matching 'microsoft.*auth' not under microsoft.com/microsoftonline.com
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1105 — Microsoft

```text
https://galilea-microsoft.com
```

- **Domain:** `galilea-microsoft.com`
- **Technique:** Target-name-prefixed combosquat impersonating a tenant-specific Microsoft portal
- **Detection:** Watch CT logs for certificates on '<customername>-microsoft.*'
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1106 — Microsoft 365

```text
https://360behavioralhealth-microsoft.com
```

- **Domain:** `360behavioralhealth-microsoft.com`
- **Technique:** Healthcare-organization combosquat posing as that tenant's Microsoft login
- **Detection:** Alert on newly registered domains containing a known customer/partner name plus 'microsoft'
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1107 — Microsoft OneDrive

```text
https://televisaunivision-onedrive.com
```

- **Domain:** `televisaunivision-onedrive.com`
- **Technique:** Media-company combosquat impersonating a branded OneDrive share portal
- **Detection:** Monitor '<brand>-onedrive' and '<brand>-sharepoint' registrations for your org and partners
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1108 — Microsoft Outlook

```text
https://outlooksync.cfd
```

- **Domain:** `outlooksync.cfd`
- **Technique:** Mailbox-sync lure combosquat on .cfd TLD
- **Detection:** Block Microsoft brand tokens on .cfd/.sbs/.icu/.autos outright
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1109 — Microsoft Outlook

```text
https://outex-money-outlook.sbs
```

- **Domain:** `outex-money-outlook.sbs`
- **Technique:** Finance-lure combosquat on .sbs TLD mixing a fake exchange name with Outlook
- **Detection:** Alert on multi-token hyphenated .sbs domains containing 'outlook'
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1110 — Microsoft OneDrive

```text
https://onedrivevault.com
```

- **Domain:** `onedrivevault.com`
- **Technique:** Fake 'OneDrive Personal Vault' sign-in combosquat
- **Detection:** Hunt onedrive + vault/secure/locker tokens in first-seen domains
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1111 — Microsoft

```text
https://microsoftwarcraft.com
```

- **Domain:** `microsoftwarcraft.com`
- **Technique:** Gaming-themed brand impersonation domain fronting a Microsoft account sign-in
- **Detection:** Flag 'microsoft' + Xbox/game-title tokens; Microsoft gaming brands use xbox.com domains
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1112 — Microsoft Azure / Entra ID

```text
https://microsoftsovereigncloud.com
```

- **Domain:** `microsoftsovereigncloud.com`
- **Technique:** Enterprise 'Sovereign Cloud' themed impersonation domain targeting admin credentials
- **Detection:** Alert on 'microsoft' + cloud/azure/sovereign/gov tokens registered outside Microsoft
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1113 — Microsoft

```text
https://microsoftperception.com
```

- **Domain:** `microsoftperception.com`
- **Technique:** Generic brand-impersonation domain from a bulk 'microsoft<word>' registration batch
- **Detection:** Pivot on registrant email / NS records to enumerate sibling microsoft* domains
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1114 — Microsoft 365

```text
https://microsoftonline-live.com
```

- **Domain:** `microsoftonline-live.com`
- **Technique:** Compound typosquat merging microsoftonline and live brand strings
- **Detection:** Regex: microsoftonline[-_.a-z0-9]+ outside microsoftonline.com → block
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1115 — Microsoft 365

```text
https://microsoftnline-p.net
```

- **Domain:** `microsoftnline-p.net`
- **Technique:** Dropped-character typosquat of microsoftonline ('nline') for sign-in capture
- **Detection:** Fuzzy-match omission/insertion variants of 'microsoftonline' in DNS and proxy logs
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1116 — Microsoft Bookings

```text
https://microsoftbookingz.top
```

- **Domain:** `microsoftbookingz.top`
- **Technique:** Microsoft Bookings themed combosquat (z-suffix) on .top TLD
- **Detection:** Hunt z/s-pluralized Microsoft product names (bookingz, teamz, formz) in new domains
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1117 — Microsoft Bookings

```text
https://microsoftbookingz.com
```

- **Domain:** `microsoftbookingz.com`
- **Technique:** Sibling .com registration of the microsoftbookingz lure cluster
- **Detection:** Sweep matching SLDs across TLDs when one member of a cluster is identified
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1118 — Microsoft 365

```text
https://microsoft365.studio
```

- **Domain:** `microsoft365.studio`
- **Technique:** Exact 'microsoft365' brand string on .studio TLD, apex of a known phishing host tree
- **Detection:** Block the whole zone, not just known subdomains, once any host under it is flagged
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1119 — Microsoft

```text
https://microsoft-support.help
```

- **Domain:** `microsoft-support.help`
- **Technique:** Fake Microsoft support portal on .help TLD (tech-support + credential phishing)
- **Detection:** Alert on 'support'/'helpdesk' + 'microsoft' domains on .help/.live/.support TLDs
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1120 — Microsoft OneDrive

```text
https://firewall-onedrive.com
```

- **Domain:** `firewall-onedrive.com`
- **Technique:** Security-themed OneDrive combosquat implying a scan/quarantine of shared files
- **Detection:** Hunt firewall/scan/quarantine/defender tokens paired with Microsoft brand names
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-18

### mfs-1121 — Microsoft Outlook

```text
https://outlookicon.com
```

- **Domain:** `outlookicon.com`
- **Technique:** Generic Outlook combosquat hosting a cloned sign-in page
- **Detection:** Baseline all 'outlook*' registrable domains; only outlook.com/office.com are legitimate
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1122 — Microsoft Outlook

```text
https://outlookbot.com
```

- **Domain:** `outlookbot.com`
- **Technique:** Automation/bot-themed Outlook combosquat for mailbox credential capture
- **Detection:** Flag 'outlook' + bot/api/sync tokens in newly registered domains
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1123 — Microsoft Outlook

```text
https://outlookanalysis.com
```

- **Domain:** `outlookanalysis.com`
- **Technique:** Reporting-themed Outlook combosquat used as credential landing page
- **Detection:** Correlate first-seen 'outlook*' domains with inbound mail link clicks in the same hour
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1124 — Microsoft Office 365

```text
https://office365accs.com
```

- **Domain:** `office365accs.com`
- **Technique:** Account-abbreviation combosquat ('accs') impersonating Office 365 login
- **Detection:** Hunt 'office365' + acct/accs/account tokens; also indicative of account-resale infrastructure
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1125 — Microsoft 365

```text
https://microsoftonlinesecurity.shop
```

- **Domain:** `microsoftonlinesecurity.shop`
- **Technique:** Security-alert combosquat merging microsoftonline + security on .shop TLD
- **Detection:** Block 'microsoftonline' as a substring on all non-Microsoft registrable domains
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1126 — Microsoft 365

```text
https://microsoft364.net
```

- **Domain:** `microsoft364.net`
- **Technique:** Digit-shift typosquat of microsoft365 on .net TLD
- **Detection:** Pre-emptively block microsoft364/366/3655 across common TLDs
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1127 — Microsoft Teams

```text
https://microsoft-tems.com
```

- **Domain:** `microsoft-tems.com`
- **Technique:** Dropped-character typosquat of Microsoft Teams used for meeting-join sign-in lures
- **Detection:** Fuzzy-match 'teams' omission variants (tems, teams-, taems) with 'microsoft'
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1128 — Microsoft 365

```text
https://microsoft-sap.com
```

- **Domain:** `microsoft-sap.com`
- **Technique:** Dual-brand combosquat (Microsoft + SAP) targeting enterprise SSO credentials
- **Detection:** Alert on domains combining two enterprise vendor brands; near-always phishing
- **Source:** phishunt.io — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1129 — Microsoft 365

```text
https://view-stmt.uprevia.com/login?method=signin&mode=secure&client_id=8a30ed6-53592-41922-0d22-aaab5901c&privacy=on&sso_reload=true&offer_ref=https%3A%2F%2Flogin.microsoftonline.com%2F
```

- **Domain:** `view-stmt.uprevia.com`
- **Technique:** Phishing kit on a hijacked/throwaway domain; fake M365 login with offer_ref pointing at the real login.microsoftonline.com to look legitimate
- **Detection:** Hunt proxy URLs containing 'offer_ref=https%3A%2F%2Flogin.microsoftonline.com' or the query triplet method=signin&mode=secure&sso_reload=true
- **Source:** OpenPhish — https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1130 — Microsoft Outlook

```text
http://outlook-8.onrender.com
```

- **Domain:** `outlook-8.onrender.com`
- **Technique:** Credential-harvesting Outlook sign-in clone hosted on free Render.com PaaS subdomain
- **Detection:** Alert on proxy/DNS requests to *.onrender.com hosts whose page title or form posts reference Outlook/Microsoft sign-in; onrender.com is rarely a legitimate corporate auth destination
- **Source:** OpenPhish (via phishunt.io) — https://phishunt.io/source/openphish/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1131 — Microsoft Outlook / Office 365

```text
https://outlook.accountonline-officeportal.lunarvelvetshell.org
```

- **Domain:** `outlook.accountonline-officeportal.lunarvelvetshell.org`
- **Technique:** Deep-subdomain brand stuffing — 'outlook.accountonline-officeportal' prefixed onto an unrelated attacker apex to fake an Outlook account portal
- **Detection:** Hunt DNS/proxy logs for FQDNs containing 'outlook', 'officeportal' or 'accountonline' as left-hand labels where the registrable domain is NOT microsoft.com/microsoftonline.com/live.com
- **Source:** phishunt.io Microsoft brand feed — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1132 — Microsoft 365 (Entra ID device code)

```text
https://black-friday-angebote.yann-docs-0112600.workers.dev
```

- **Domain:** `black-friday-angebote.yann-docs-0112600.workers.dev`
- **Technique:** OAuth device-code phishing — fake Microsoft 'identity verification' page tells victim to generate a code and paste it into the real Microsoft sign-in, granting attacker tokens; reached via Constant Contact → S3 → Cloudflare Workers redirect chain
- **Detection:** Alert on Entra ID sign-in logs with authenticationProtocol = deviceCode where the client app is unexpected (e.g. Microsoft Authentication Broker / Visual Studio Code) and the IP ASN differs from the user's normal egress; also block *.workers.dev at the proxy
- **Source:** ThreadLinqs Intelligence (TL-2026-6716) — https://intel.threadlinqs.com/threat/TL-2026-6716
- **Status:** active
- **First seen:** 2026-11-23

### mfs-1142 — Microsoft 365

```text
https://cgfcbftdsf-microsoft-auth-portal.static.hf.space
```

- **Domain:** `cgfcbftdsf-microsoft-auth-portal.static.hf.space`
- **Technique:** AI-generated fake Microsoft sign-in page built with Hugging Face DeepSite and hosted free on Hugging Face Spaces; exfiltrates credentials to a Telegram bot then redirects to real Outlook
- **Detection:** Alert on any *.hf.space request from corporate endpoints whose Space slug contains 'microsoft', 'auth', 'login' or 'portal'; outbound api.telegram.org from a browser session is a second strong signal
- **Source:** Aikido Security — https://www.aikido.dev/blog/hugging-face-phishing-pages
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1143 — Microsoft 365

```text
https://ffncthyhhdd-skema-security-portal.static.hf.space
```

- **Domain:** `ffncthyhhdd-skema-security-portal.static.hf.space`
- **Technique:** DeepSite-built Microsoft credential page on Hugging Face Spaces, branded as a target university's 'security portal'
- **Detection:** Treat *.static.hf.space as a non-business category and block by default; hunt Space slugs that combine an org name with 'security'/'portal'
- **Source:** Aikido Security — https://www.aikido.dev/blog/hugging-face-phishing-pages
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1144 — Microsoft 365

```text
https://dfgfgg-skemavision-sparkles.static.hf.space
```

- **Domain:** `dfgfgg-skemavision-sparkles.static.hf.space`
- **Technique:** DeepSite-built Microsoft sign-in clone on Hugging Face Spaces using a randomized owner handle and benign-looking Space name
- **Detection:** Randomized keyboard-mash owner handles (e.g. 'dfgfgg', 'cgfcbftdsf', 'ffncthyhhdd') on hf.space are a reliable phishing indicator — hunt the owner label, not the brand keyword
- **Source:** Aikido Security — https://www.aikido.dev/blog/hugging-face-phishing-pages
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1145 — Microsoft 365

```text
https://67gsf00.3utilities.com/
```

- **Domain:** `67gsf00.3utilities.com`
- **Technique:** Multi-hop redirect chain into reverse-proxy (AiTM) fake Microsoft sign-in; recipient address carried in URL fragment
- **Detection:** Alert on proxy/DNS hits to *.3utilities.com (dynamic-DNS) and on outbound URLs containing a '#' fragment that matches a local user's SMTP address
- **Source:** ThreadLinqs Intel (TL-2026-6951) — https://intel.threadlinqs.com/threat/TL-2026-6951
- **Status:** active
- **First seen:** 2026-11-27

### mfs-1146 — Microsoft 365

```text
https://gmxe3s.studiview.vu/bd0cb56d9086
```

- **Domain:** `gmxe3s.studiview.vu`
- **Technique:** Intermediate hop in 'Verify Access' AiTM chain; random subdomain + hex path per recipient
- **Detection:** Flag first-seen .vu TLD domains with single-label random subdomains in web proxy logs; low-reputation + no prior org history
- **Source:** ThreadLinqs Intel (TL-2026-6951) — https://intel.threadlinqs.com/threat/TL-2026-6951
- **Status:** active
- **First seen:** 2026-11-27

### mfs-1147 — Microsoft 365

```text
https://app.totalesafety.com/us/ghdjg-uuids
```

- **Domain:** `app.totalesafety.com`
- **Technique:** Fake verification screen hop preceding Microsoft credential-harvest page
- **Detection:** Hunt proxy logs for paths matching /us/*-uuids on non-corporate domains; correlate with Microsoft-themed inbound mail in the same 10-minute window
- **Source:** ThreadLinqs Intel (TL-2026-6951) — https://intel.threadlinqs.com/threat/TL-2026-6951
- **Status:** active
- **First seen:** 2026-11-27

### mfs-1148 — Microsoft 365

```text
https://armantejaratmoghadam.ir/cgi/css/
```

- **Domain:** `armantejaratmoghadam.ir`
- **Technique:** Compromised legitimate site used as redirector to Microsoft AiTM phishing page
- **Detection:** Alert on requests to /cgi/css/ style directory paths on .ir domains; treat compromised-CMS redirectors as high risk when referrer is webmail
- **Source:** ThreadLinqs Intel (TL-2026-6951) — https://intel.threadlinqs.com/threat/TL-2026-6951
- **Status:** active
- **First seen:** 2026-11-27

### mfs-1149 — Microsoft 365 / Entra ID

```text
https://damane.cloud
```

- **Domain:** `damane.cloud`
- **Technique:** NakedPages phishing framework backend reached via abuse of the real login.microsoftonline.com OAuth authorize endpoint (prompt=none redirect_uri abuse)
- **Detection:** Hunt Entra ID sign-in/audit logs for consent or authorize events on multi-tenant app IDs 6ef7853e-61e3-4265-af74-b197f5230b19 and 981f26f8-00c9-407a-9fd9-058d374656f8, then pivot on the redirect host
- **Source:** Eye Security Labs — https://labs.eye.security/microsoft-login-page-abused-as-phishing-redirector/
- **Status:** active
- **First seen:** 2026-11-20

### mfs-1150 — Microsoft 365 / Entra ID

```text
https://yukazimani.com
```

- **Domain:** `yukazimani.com`
- **Technique:** NakedPages credential-harvest page delivered via login.microsoftonline.com open-redirect-style OAuth redirect_uri abuse
- **Detection:** Block/alert on any non-Microsoft redirect_uri observed in /common/oauth2/v2.0/authorize URLs in mail bodies and proxy logs
- **Source:** Eye Security Labs — https://labs.eye.security/microsoft-login-page-abused-as-phishing-redirector/
- **Status:** active
- **First seen:** 2026-11-20

### mfs-1151 — Microsoft 365 / Entra ID

```text
https://chouests.com
```

- **Domain:** `chouests.com`
- **Technique:** NakedPages variant; Cloudflare Worker CAPTCHA gate fronting the fake Microsoft sign-in
- **Detection:** Correlate a *.workers.dev CAPTCHA hop immediately followed by a first-seen .com host and then an Entra ID sign-in from a new ASN
- **Source:** Eye Security Labs — https://labs.eye.security/microsoft-login-page-abused-as-phishing-redirector/
- **Status:** active
- **First seen:** 2026-11-20

### mfs-1152 — Microsoft Account / Azure

```text
https://azure-microsoft-account-securitusa.clicketcloud.com
```

- **Domain:** `azure-microsoft-account-securitusa.clicketcloud.com`
- **Technique:** Typosquat subdomain ('securitusa') on a shared hosting provider serving a fake Microsoft account security page
- **Detection:** Regex proxy/DNS for hostnames containing both 'microsoft' and 'securit' outside microsoft.com; alert on any 'azure-microsoft-*' label
- **Source:** PhishPin — https://www.phishpin.com/phishing/microsoft-account
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1153 — Microsoft Account

```text
https://microsoftaccountverification.validations.repl.co
```

- **Domain:** `microsoftaccountverification.validations.repl.co`
- **Technique:** Free dev-platform hosting (Replit) serving a 'account verification' credential-harvest clone
- **Detection:** Block *.repl.co for corporate users or alert on any repl.co hostname containing microsoft/office/outlook labels
- **Source:** PhishPin — https://www.phishpin.com/phishing/microsoft-account
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1154 — Outlook / Microsoft Account

```text
https://auth-outlook-microsoft-account-com-000000000000-redi.s3.ap-northeast-2.amazonaws.com
```

- **Domain:** `auth-outlook-microsoft-account-com-000000000000-redi.s3.ap-northeast-2.amazonaws.com`
- **Technique:** S3 static-website bucket abuse; brand keywords stuffed into the bucket name to spoof an auth redirect
- **Detection:** Hunt for S3 website endpoints whose bucket name contains 'microsoft', 'outlook', 'auth' or 'redi'; these are never legitimate Microsoft auth hosts
- **Source:** PhishPin — https://www.phishpin.com/phishing/microsoft-account
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1170 — Microsoft 365 / Entra ID

```text
https://workportalsso.com
```

- **Domain:** `workportalsso.com`
- **Technique:** Fake corporate 'SSO work portal' lure in the AI-event invitation campaign; 'Continue with Microsoft' leads to Kali365 device-code or VoidProxy AiTM capture
- **Detection:** Hunt first-seen domains combining 'sso' + 'portal'/'work'; alert on Entra ID sign-ins where the app is a device-code grant from a residential ASN
- **Source:** ThreatDefence — https://threatdefence.com/article/event-invitation-phishing-detection-hunting-prevention
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1171 — Microsoft 365 / Entra ID

```text
https://ssoeventportal.com
```

- **Domain:** `ssoeventportal.com`
- **Technique:** Event-registration SSO lure funnelling victims to Microsoft sign-in proxies (VoidProxy AiTM)
- **Detection:** Block newly registered domains matching /sso.*(event|portal|meeting)/; correlate clicks with collection server 217.60.102.48
- **Source:** ThreatDefence — https://threatdefence.com/article/event-invitation-phishing-detection-hunting-prevention
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1172 — Microsoft 365 / Entra ID

```text
https://ssomeetingportal.com
```

- **Domain:** `ssomeetingportal.com`
- **Technique:** Fake meeting-SSO portal in the same event-invite cluster; harvests Microsoft work-account sessions
- **Detection:** Same regex family as ssoeventportal.com; also alert on any external 'meeting portal' host that renders a Microsoft logon form
- **Source:** ThreatDefence — https://threatdefence.com/article/event-invitation-phishing-detection-hunting-prevention
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1173 — Microsoft 365 (Anthropic/Claude-themed lure)

```text
https://claudewebinnar.com
```

- **Domain:** `claudewebinnar.com`
- **Technique:** Typosquat AI-webinar invite ('webinnar') offering free AI access; 'Sign in with Microsoft' routes to a Microsoft sign-in proxy
- **Detection:** Hunt for AI-vendor typosquats (claude/openai/anthropic + webinar/event/rsvp) in mail and proxy logs; these lures target work-account SSO, not consumer accounts
- **Source:** ThreatDefence — https://threatdefence.com/article/event-invitation-phishing-detection-hunting-prevention
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1174 — Microsoft 365 / Google Workspace

```text
https://gle-access-eventregister.icu
```

- **Domain:** `gle-access-eventregister.icu`
- **Technique:** Event-registration lure domain in the AI-events cluster presenting both Microsoft and Google sign-in options
- **Detection:** Block the .icu TLD or alert on any .icu host appearing in inbound mail; this cluster reuses .icu heavily
- **Source:** ThreatDefence — https://threatdefence.com/article/event-invitation-phishing-detection-hunting-prevention
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1175 — Microsoft 365 / Entra ID

```text
https://passkeyhelpdesk.com
```

- **Domain:** `passkeyhelpdesk.com`
- **Technique:** Help-desk impersonation (voice/SMS/Teams) driving victims to a fake Microsoft passkey/MFA enrollment page; AiTM session-token theft
- **Detection:** Alert on Entra ID 'authentication method registration' events (new passkey/FIDO2) shortly after a sign-in from a new device; block passkey-themed external domains
- **Source:** CyberPress — https://cyberpress.org/passkey-phishing-hijacks-microsoft-365/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1176 — Microsoft 365 / Entra ID

```text
https://secure-passkey.com
```

- **Domain:** `secure-passkey.com`
- **Technique:** Fake Microsoft passkey-setup portal used for AiTM credential and session capture, then Graph API abuse
- **Detection:** Hunt for Graph API enumeration (users/groups/directoryRoles) from a token whose sign-in immediately followed a new passkey registration
- **Source:** CyberPress — https://cyberpress.org/passkey-phishing-hijacks-microsoft-365/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1177 — Microsoft 365 / Entra ID

```text
https://add-passkey.com
```

- **Domain:** `add-passkey.com`
- **Technique:** Wildcard-subdomain phishing (e.g. contoso.add-passkey.com) embedding the victim's company name to spoof a Microsoft passkey enrollment flow
- **Detection:** DNS-hunt for any subdomain of add-passkey.com matching your own tenant/brand name; a company-named subdomain on a third-party root is a reliable targeting signal
- **Source:** CyberPress — https://cyberpress.org/passkey-phishing-hijacks-microsoft-365/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1178 — Microsoft OneDrive

```text
https://salondawajine-onedrive.com
```

- **Domain:** `salondawajine-onedrive.com`
- **Technique:** Typosquat/brand-combo NRD hosting fake OneDrive document-share sign-in
- **Detection:** Alert on newly-registered domains matching regex /-?onedrive(-|\.)/ that are not *.onedrive.com or *.sharepoint.com
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1179 — Microsoft Outlook

```text
https://outlookbiotechnology.com
```

- **Domain:** `outlookbiotechnology.com`
- **Technique:** Typosquat NRD — 'outlook' + vertical keyword, credential harvest
- **Detection:** Hunt proxy logs for first-seen hostnames starting with 'outlook' that resolve outside Microsoft ASNs (AS8075/AS8068)
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1180 — Microsoft 365

```text
https://office365-upload.click
```

- **Domain:** `office365-upload.click`
- **Technique:** Typosquat NRD on cheap .click TLD, file-upload lure to O365 login
- **Detection:** Block/alert on 'office365' or 'o365' labels under low-reputation TLDs (.click/.cfd/.sbs/.icu/.casa)
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1181 — Microsoft

```text
https://microsoftupdateonline.com
```

- **Domain:** `microsoftupdateonline.com`
- **Technique:** Typosquat NRD posing as Microsoft update/security notice
- **Detection:** Flag NRDs combining 'microsoft' with update|online|verify|secure within 7 days of registration
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1182 — Microsoft

```text
https://microsoftindiamarketing.com
```

- **Domain:** `microsoftindiamarketing.com`
- **Technique:** Typosquat NRD — 'microsoft' + region/department string
- **Detection:** Alert on 'microsoft' + country-name labels (india|turkey|indonesia|brasil) not on Microsoft name servers
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1183 — Microsoft 365

```text
https://microsoft365-notification.com
```

- **Domain:** `microsoft365-notification.com`
- **Technique:** Typosquat NRD, service-health/notification lure to fake M365 sign-in
- **Detection:** Correlate with Nov 2026 M365 'service health alert' lure cluster; alert on microsoft365-* NRDs
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1184 — Microsoft Entra ID

```text
https://microsoft-organization.com
```

- **Domain:** `microsoft-organization.com`
- **Technique:** Typosquat NRD mimicking tenant/organization sign-in prompt
- **Detection:** Hunt for 'microsoft-organization(s)' hostnames in Entra sign-in logs as non-Microsoft redirect_uri referers
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1185 — Microsoft Hotmail/Live

```text
https://gata-hotmail.com
```

- **Domain:** `gata-hotmail.com`
- **Technique:** Typosquat NRD — prefix + '-hotmail' pattern used by consumer-account phishing
- **Detection:** Regex /[a-z0-9]+-hotmail\.com$/ on NRD feeds; none are Microsoft-owned
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1186 — Microsoft Outlook

```text
https://outlookpunjab.com
```

- **Domain:** `outlookpunjab.com`
- **Technique:** Typosquat NRD — 'outlook' + region string
- **Detection:** Alert on outlook+geography NRDs; legit Outlook is only outlook.com/office.com/live.com
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1187 — Microsoft OneDrive

```text
https://onedrivesolutions.com
```

- **Domain:** `onedrivesolutions.com`
- **Technique:** Typosquat NRD, fake OneDrive share portal
- **Detection:** Block onedrive* second-level domains not owned by Microsoft at the egress proxy
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1188 — Microsoft OneDrive

```text
https://onedrivemultipleportraitsshared.com
```

- **Domain:** `onedrivemultipleportraitsshared.com`
- **Technique:** Long-string 'shared document' lure domain → fake M365 sign-in
- **Detection:** Hunt hostnames >25 chars containing onedrive+shared/document — classic kit naming
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1189 — Microsoft

```text
https://microsoftservis.site
```

- **Domain:** `microsoftservis.site`
- **Technique:** Turkish-language 'servis' support-scam typosquat on .site
- **Detection:** Alert on microsoft+localized-support words (servis|iletisim|soporte|securite) under .site/.online
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1190 — Microsoft

```text
https://microsoftiletisim.site
```

- **Domain:** `microsoftiletisim.site`
- **Technique:** Turkish 'iletişim' (contact) support-themed typosquat
- **Detection:** Same cluster as microsoftservis.site — pivot on registrar/NS and co-registered .site domains
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1191 — Microsoft Entra ID

```text
https://microsoftauth.live
```

- **Domain:** `microsoftauth.live`
- **Technique:** Fake auth endpoint typosquat, likely AiTM reverse proxy
- **Detection:** Any hostname containing 'microsoftauth' or 'auth-microsoft' outside login.microsoftonline.com is hostile
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1192 — Microsoft Entra ID

```text
https://microsoft-auth-verification.com
```

- **Domain:** `microsoft-auth-verification.com`
- **Technique:** MFA/verification-themed typosquat, credential + OTP relay
- **Detection:** Alert on microsoft+auth+verif* NRDs; check Entra logs for sign-ins with unfamiliar user-agent right after visit
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1193 — Microsoft

```text
https://micr0soft.work
```

- **Domain:** `micr0soft.work`
- **Technique:** Homoglyph typosquat (zero for 'o') on .work TLD
- **Detection:** Run a leetspeak permutation list (micr0soft, rnicrosoft, microsft, micorsoft) against DNS logs daily
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1194 — Microsoft Hotmail/Live

```text
https://hotmail24.com
```

- **Domain:** `hotmail24.com`
- **Technique:** Typosquat NRD targeting consumer Hotmail credentials
- **Detection:** Block hotmail* domains other than hotmail.com/.co.uk/.fr etc. owned by Microsoft
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1195 — Microsoft Outlook

```text
https://attachment-outlook.com
```

- **Domain:** `attachment-outlook.com`
- **Technique:** HTML/attachment-view lure domain leading to Outlook credential page
- **Detection:** Hunt for 'attachment', 'efax', 'docshare' combined with outlook/onedrive in hostname
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1196 — Microsoft Outlook / Defender

```text
https://outlkook-mail-protection-microsoftau.com
```

- **Domain:** `outlkook-mail-protection-microsoftau.com`
- **Technique:** Misspelled 'outlkook' + fake mail-protection/quarantine lure
- **Detection:** Fuzzy-match outlook with edit distance 1-2 (outlkook, outlok, out1ook, outook) over DNS and mail URLs
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-29

### mfs-1197 — Microsoft

```text
https://oss-microsoft.com
```

- **Domain:** `oss-microsoft.com`
- **Technique:** Typosquat NRD posing as Microsoft object-storage/CDN host
- **Detection:** Alert on cdn-|s3-|oss-|storage- prefixes paired with 'microsoft'
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-29

### mfs-1198 — Microsoft OneDrive

```text
https://onedrivemainfiledocument.com
```

- **Domain:** `onedrivemainfiledocument.com`
- **Technique:** Keyword-stuffed document-share lure domain
- **Detection:** Flag hostnames containing onedrive + (file|document|doc|share) concatenated without separators
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-29

### mfs-1199 — Microsoft OneDrive

```text
https://onedrivelogin.sbs
```

- **Domain:** `onedrivelogin.sbs`
- **Technique:** Typosquat on abuse-heavy .sbs TLD, direct 'login' naming
- **Detection:** Baseline-block .sbs/.cfd/.icu/.top at the proxy; these TLDs carry near-zero legitimate enterprise traffic
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-29

### mfs-1200 — Microsoft OneDrive

```text
https://onedrive-docshare.net
```

- **Domain:** `onedrive-docshare.net`
- **Technique:** 'docshare' lure domain, same kit family as onedrive-docshare.com
- **Detection:** Pivot on the onedrive-docshare string across TLDs (.com/.net seen); check shared hosting IP for siblings
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-29

### mfs-1201 — Microsoft OneDrive

```text
https://sharedfile-onedrive.com
```

- **Domain:** `sharedfile-onedrive.com`
- **Technique:** Shared-file notification lure → fake M365 sign-in
- **Detection:** Alert when a user visits a 'shared file' domain then authenticates to Entra from a new ASN within 10 min
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-28

### mfs-1202 — Microsoft Outlook

```text
https://secure-0utlookportal.cloud
```

- **Domain:** `secure-0utlookportal.cloud`
- **Technique:** Homoglyph ('0utlook') + 'secure portal' typosquat on .cloud
- **Detection:** Permutation-scan outlook with 0/l/1 substitutions across .cloud/.online/.site
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-28

### mfs-1203 — Microsoft Account

```text
https://protection-account-microsoft.com
```

- **Domain:** `protection-account-microsoft.com`
- **Technique:** Account-protection/security-alert typosquat
- **Detection:** Cluster with account-security-microsoft.com and protection-microsoft.com — same word-salad kit
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-28

### mfs-1204 — Microsoft Outlook

```text
https://outlook-cloud-microsoft-aakalgaaaaaahyqdeapmec2bya.com
```

- **Domain:** `outlook-cloud-microsoft-aakalgaaaaaahyqdeapmec2bya.com`
- **Technique:** Random-token typosquat domain, likely per-victim AiTM infrastructure
- **Detection:** Flag registrable domains with >15-char high-entropy random labels plus Microsoft keywords
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-28

### mfs-1205 — Microsoft

```text
https://microsoftspros.com
```

- **Domain:** `microsoftspros.com`
- **Technique:** Pluralised typosquat ('microsofts') credential page
- **Detection:** Match /microsofts?p?ro?s?\./ family: microsoftspro.com, microsoftspros.com, microsofts.org
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-28

### mfs-1206 — Microsoft

```text
https://microsofts.org
```

- **Domain:** `microsofts.org`
- **Technique:** Pluralised typosquat on .org
- **Detection:** Block 'microsofts' as a second-level label across all TLDs — never legitimate
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-28

### mfs-1207 — Microsoft 365

```text
https://micr0soft0365.com
```

- **Domain:** `micr0soft0365.com`
- **Technique:** Double homoglyph typosquat (micr0soft + 0365)
- **Detection:** Add '0365' and 'o356' to your brand-permutation watchlist alongside micr0soft
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-28

### mfs-1208 — Microsoft Hotmail/Live

```text
https://hotmail2012.com
```

- **Domain:** `hotmail2012.com`
- **Technique:** Hotmail typosquat with numeric suffix
- **Detection:** Regex /hotmail\d{2,4}\./ — numeric-suffixed Hotmail domains are consistently phishing
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-28

### mfs-1209 — Microsoft Outlook

```text
https://docsecur-outlook.tech
```

- **Domain:** `docsecur-outlook.tech`
- **Technique:** 'Secure document' lure typosquat on .tech
- **Detection:** Hunt docsecur|securedoc|secure-docs combined with outlook/onedrive/sharepoint
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-28

### mfs-1210 — Microsoft Account

```text
https://account-security-microsoft.com
```

- **Domain:** `account-security-microsoft.com`
- **Technique:** Security-alert typosquat harvesting Microsoft account credentials
- **Detection:** Alert on 3-word hyphenated NRDs ending in '-microsoft.com'
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-28

### mfs-1211 — Microsoft

```text
https://seguranca-microsoft.com
```

- **Domain:** `seguranca-microsoft.com`
- **Technique:** Portuguese-language 'segurança' security-alert typosquat
- **Detection:** Watch localized security words + microsoft: seguranca, securite, sicherheit, seguridad
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-27

### mfs-1212 — Microsoft Outlook

```text
https://outlookinloggen.com
```

- **Domain:** `outlookinloggen.com`
- **Technique:** Dutch-language 'inloggen' (log in) typosquat
- **Detection:** Localized login verbs + outlook: inloggen, connexion, anmelden, iniciarsesion
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-27

### mfs-1213 — Microsoft Outlook

```text
https://outlookdatestamper.com
```

- **Domain:** `outlookdatestamper.com`
- **Technique:** Fake Outlook add-in/tool domain used as credential lure
- **Detection:** Hunt 'outlook' + plugin/tool nouns (plugins, datestamper, tracker, reader) in DNS first-seen
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-27

### mfs-1214 — Microsoft 365

```text
https://office365.casa
```

- **Domain:** `office365.casa`
- **Technique:** Exact-brand label on a cheap TLD (.casa)
- **Detection:** Block exact-match brand labels (office365, microsoft365, outlook) on any non-Microsoft TLD
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-27

### mfs-1215 — Microsoft Outlook

```text
https://microsoftoutlookca.com
```

- **Domain:** `microsoftoutlookca.com`
- **Technique:** Brand-concatenation typosquat with country code suffix
- **Detection:** Alert on microsoft+outlook concatenated in one label plus 2-letter country code
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-27

### mfs-1216 — Microsoft Entra ID

```text
https://microsoftonline-account.com
```

- **Domain:** `microsoftonline-account.com`
- **Technique:** 'microsoftonline' typosquat — mimics login.microsoftonline.com
- **Detection:** Any registrable domain containing 'microsoftonline' other than microsoftonline.com is hostile; alert high
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-27

### mfs-1217 — Microsoft

```text
https://microsofte.org
```

- **Domain:** `microsofte.org`
- **Technique:** Single-character-append typosquat
- **Detection:** Generate append/omit/transpose permutations of 'microsoft' and feed to DNS RPZ
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-27

### mfs-1218 — Microsoft Defender

```text
https://protection-microsoft.com
```

- **Domain:** `protection-microsoft.com`
- **Technique:** Fake Defender/mail-protection notice typosquat
- **Detection:** Cluster with protection-account-microsoft.com and account-protection-microsoft.com
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1219 — Microsoft Outlook

```text
https://outlooklane.net
```

- **Domain:** `outlooklane.net`
- **Technique:** Typosquat NRD, part of an outlook* bulk-registration batch
- **Detection:** Pivot on outlooklane across .com/.net/.digital — bulk-registered same week
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1220 — Microsoft OneDrive

```text
https://onedrivexzy.cfd
```

- **Domain:** `onedrivexzy.cfd`
- **Technique:** Random-suffix OneDrive typosquat on .cfd
- **Detection:** Block .cfd outright; also regex /onedrive[a-z]{2,4}\./ for throwaway suffixes
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1221 — Microsoft OneDrive

```text
https://onedrive-securefile.com
```

- **Domain:** `onedrive-securefile.com`
- **Technique:** Secure-file-share lure → counterfeit M365 sign-in
- **Detection:** Hunt onedrive-secure* and onedrive-doc* NRDs; all are credential pages
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1222 — Microsoft OneDrive

```text
https://onedrive-securedocs.com
```

- **Domain:** `onedrive-securedocs.com`
- **Technique:** Secure-document lure typosquat
- **Detection:** Same cluster as onedrive-securefile.com — check shared A record for additional siblings
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1223 — Microsoft OneDrive

```text
https://onedrive-docs.net
```

- **Domain:** `onedrive-docs.net`
- **Technique:** Typosquat NRD, document-share credential harvest
- **Detection:** Blocklist already has onedrive-docs.com — add .net and watch for further TLD rotation
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1224 — Microsoft 365

```text
https://office365network.com
```

- **Domain:** `office365network.com`
- **Technique:** Brand+generic-noun typosquat
- **Detection:** Flag office365* NRDs; correlate with inbound mail links from newly-seen senders
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1225 — Microsoft 365

```text
https://office365.nexus
```

- **Domain:** `office365.nexus`
- **Technique:** Exact brand label on .nexus TLD
- **Detection:** Exact-brand-on-novel-TLD rule: office365/microsoft365 outside microsoft.com delegation
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1226 — Microsoft

```text
https://microsoftspro.com
```

- **Domain:** `microsoftspro.com`
- **Technique:** Pluralised typosquat sibling of microsoftspros.com
- **Detection:** Registrar/NS pivot on the microsofts* batch registered 26-28 Nov 2026
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1227 — Microsoft

```text
https://microsoftes.com
```

- **Domain:** `microsoftes.com`
- **Technique:** Spanish-market typosquat ('microsoft' + es)
- **Detection:** Brand + locale-suffix permutations (es, ca, au, tr, br) on NRD feeds
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1228 — Microsoft Entra ID

```text
https://microsoft-secure-auth.com
```

- **Domain:** `microsoft-secure-auth.com`
- **Technique:** Likely AiTM reverse-proxy sign-in portal
- **Detection:** Treat microsoft+secure+auth hostnames as AiTM; hunt Entra sign-ins with token-binding absent
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1229 — Microsoft Entra ID

```text
https://microsoft-login.dev
```

- **Domain:** `microsoft-login.dev`
- **Technique:** Direct 'microsoft-login' typosquat on .dev
- **Detection:** High-confidence block: any 'microsoft-login' or 'login-microsoft' registrable domain
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1230 — Microsoft

```text
https://iexplore-microsoft.com
```

- **Domain:** `iexplore-microsoft.com`
- **Technique:** Fake Microsoft browser/update domain, likely support-scam or loader lure
- **Detection:** Watch Microsoft product names (iexplore, edge, defender, smartscreen) paired with 'microsoft' in NRDs
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1231 — Microsoft Account

```text
https://account-protection-microsoft.com
```

- **Domain:** `account-protection-microsoft.com`
- **Technique:** Account-protection alert typosquat
- **Detection:** Third member of the *-microsoft.com protection cluster; block the whole word-order set
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1232 — Microsoft Account

```text
https://account-microsoft.com
```

- **Domain:** `account-microsoft.com`
- **Technique:** Reversed-order brand typosquat mimicking account.microsoft.com
- **Detection:** Alert on hostnames that invert a legitimate FQDN's labels (account-microsoft vs account.microsoft)
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1233 — Microsoft Teams

```text
https://teams-microsoft.com
```

- **Domain:** `teams-microsoft.com`
- **Technique:** Meeting/chat-invite lure typosquat
- **Detection:** Block teams-microsoft / microsoft-teams registrable domains; legit is teams.microsoft.com
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1234 — Microsoft Outlook

```text
https://sustainability-outlook.com
```

- **Domain:** `sustainability-outlook.com`
- **Technique:** Business-theme + 'outlook' NRD batch used for corporate credential lures
- **Detection:** Bulk-registration cluster: sustainability-, procurement-, manufacturing-, ai- + outlook on 2026-11-25
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1235 — Microsoft Outlook

```text
https://procurement-outlook.com
```

- **Domain:** `procurement-outlook.com`
- **Technique:** Procurement/bid-invitation lure domain (same batch)
- **Detection:** Pivot WHOIS/NS on the 2026-11-25 *-outlook.com batch for the full set
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1236 — Microsoft Outlook

```text
https://manufacturing-outlook.com
```

- **Domain:** `manufacturing-outlook.com`
- **Technique:** Sector-themed 'outlook' lure domain (same batch)
- **Detection:** Same registrar batch as procurement-outlook.com and sustainability-outlook.com
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1237 — Microsoft Outlook

```text
https://outlookworks.digital
```

- **Domain:** `outlookworks.digital`
- **Technique:** Typosquat on .digital, part of an outlook* bulk batch
- **Detection:** Block the .digital outlook* batch: outlookworks, outlookpoint, outlookloop, outlooklane
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1238 — Microsoft Outlook

```text
https://outlookproxy.com
```

- **Domain:** `outlookproxy.com`
- **Technique:** Name suggests reverse-proxy AiTM relay for Outlook sign-in
- **Detection:** Treat as AiTM: hunt for Entra sessions where the IP differs from the user's normal egress
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1239 — Microsoft Outlook

```text
https://outlookpoint.digital
```

- **Domain:** `outlookpoint.digital`
- **Technique:** Typosquat, outlook* .digital bulk batch
- **Detection:** Single registrant batch 2026-11-25 — block by NS/registrant rather than one-by-one
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1240 — Microsoft Outlook

```text
https://outlookloop.digital
```

- **Domain:** `outlookloop.digital`
- **Technique:** Typosquat, outlook* .digital bulk batch
- **Detection:** Same batch as outlookpoint.digital / outlookworks.digital
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1241 — Microsoft Outlook

```text
https://outlooklane.digital
```

- **Domain:** `outlooklane.digital`
- **Technique:** Typosquat, outlook* .digital bulk batch
- **Detection:** Pairs with outlooklane.com/.net — cross-TLD rotation of one lure name
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1242 — Microsoft Outlook

```text
https://outlooklane.com
```

- **Domain:** `outlooklane.com`
- **Technique:** Typosquat NRD, cross-TLD sibling of outlooklane.net/.digital
- **Detection:** When one TLD of a lure name appears, pre-emptively block .com/.net/.org/.digital variants
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1243 — Microsoft 365

```text
https://office365-app.com
```

- **Domain:** `office365-app.com`
- **Technique:** Fake O365 app/install portal typosquat
- **Detection:** Alert on office365-* and microsoft365-* hyphenated NRDs
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1244 — Microsoft Entra ID

```text
https://microsofttoken.org
```

- **Domain:** `microsofttoken.org`
- **Technique:** Token/device-code themed typosquat (consistent with device-code phishing kits)
- **Detection:** Correlate visits with Entra AuditLogs device-code grants from unfamiliar client IDs
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1245 — Microsoft

```text
https://microsoftpaint.org
```

- **Domain:** `microsoftpaint.org`
- **Technique:** Microsoft product-name typosquat used for brand-trust lures
- **Detection:** Monitor Microsoft first-party product names registered outside microsoft.com
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1246 — Microsoft

```text
https://microsoft-tr.xyz
```

- **Domain:** `microsoft-tr.xyz`
- **Technique:** Turkey-targeted typosquat on .xyz
- **Detection:** Cluster with microsoft-tr.com, microsoftturkey.com, microsoftturkiye.com, microsoftservis.site
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1247 — Microsoft

```text
https://microsoft-tr.com
```

- **Domain:** `microsoft-tr.com`
- **Technique:** Turkey-targeted typosquat, sibling of microsoft-tr.xyz
- **Detection:** Same Turkish-language Microsoft support-scam cluster active Nov 2026
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1248 — Microsoft

```text
https://update-microsoft.help
```

- **Domain:** `update-microsoft.help`
- **Technique:** Fake update/support portal typosquat on .help
- **Detection:** Block .help/.support TLDs combined with vendor brand names
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1249 — Microsoft OneDrive

```text
https://shimmick-onedrive.com
```

- **Domain:** `shimmick-onedrive.com`
- **Technique:** Victim-org-name + OneDrive — targeted document-share phish (Shimmick, construction)
- **Detection:** Highest-fidelity rule: alert on NRDs containing your own company name + onedrive/sharepoint/outlook
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1250 — Microsoft Outlook

```text
https://outlooksucksfr.org
```

- **Domain:** `outlooksucksfr.org`
- **Technique:** Decoy-named Outlook typosquat (French-targeted)
- **Detection:** Don't filter on 'plausible' naming — any outlook* registrable domain warrants review
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1251 — Microsoft Outlook

```text
https://outlookreader.com
```

- **Domain:** `outlookreader.com`
- **Technique:** Fake Outlook message-reader lure domain
- **Detection:** Hunt outlook + reader/viewer/preview naming in URL paths and hostnames
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1252 — Microsoft Outlook / OWA

```text
https://outlook-webmail.com
```

- **Domain:** `outlook-webmail.com`
- **Technique:** Fake OWA webmail sign-in typosquat
- **Detection:** Block outlook-webmail / owa-* NRDs; compare against real OWA host for your tenant
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1253 — Microsoft Outlook

```text
https://outlook-login.com
```

- **Domain:** `outlook-login.com`
- **Technique:** Direct 'outlook-login' credential-harvest typosquat
- **Detection:** High-confidence block pattern: brand + '-login' or 'login-' + brand
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1254 — Microsoft OneDrive

```text
https://onedrivesupport.com
```

- **Domain:** `onedrivesupport.com`
- **Technique:** Fake OneDrive support-portal typosquat
- **Detection:** Pairs with onedrivehelp.com already blocked — same support-scam naming family
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1255 — Microsoft OneDrive

```text
https://onedrive-docshare.com
```

- **Domain:** `onedrive-docshare.com`
- **Technique:** 'docshare' document-share lure, .com sibling of onedrive-docshare.net
- **Detection:** Block both TLDs and monitor for .org/.info rotation of the same label
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1256 — Microsoft 365

```text
https://office365slot.com
```

- **Domain:** `office365slot.com`
- **Technique:** Mailbox-quota/'slot' themed O365 credential lure
- **Detection:** Hunt O365 brand + quota/storage/slot/mailbox-full wording in hostnames and subjects
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1257 — Microsoft

```text
https://microsoftdns.com
```

- **Domain:** `microsoftdns.com`
- **Technique:** Infrastructure-themed typosquat lending false legitimacy
- **Detection:** Alert on microsoft + infra nouns (dns, cdn, api, setup, update, network)
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1258 — Microsoft Entra ID

```text
https://microsoft-organizations.com
```

- **Domain:** `microsoft-organizations.com`
- **Technique:** Tenant/organization sign-in typosquat, plural sibling of microsoft-organization.com
- **Detection:** Block singular and plural forms together; registered days apart by the same actor
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1259 — Microsoft Live / Entra ID

```text
https://microsoft-live-online.com
```

- **Domain:** `microsoft-live-online.com`
- **Technique:** Triple-brand-keyword typosquat (microsoft + live + online)
- **Detection:** Score NRDs by count of Microsoft brand tokens in one label; ≥2 tokens = auto-block
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1260 — Microsoft Entra ID

```text
https://microsoft-auth-check.com
```

- **Domain:** `microsoft-auth-check.com`
- **Technique:** MFA-check themed typosquat, sibling of microsoft-auth-verification.com
- **Detection:** Same microsoft-auth-* cluster registered 24-30 Nov 2026 — block the prefix wholesale
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1261 — Microsoft

```text
https://micros0ft.tel
```

- **Domain:** `micros0ft.tel`
- **Technique:** Homoglyph typosquat on the unusual .tel TLD
- **Detection:** Alert on brand permutations landing on rare TLDs (.tel/.casa/.nexus/.work) — near-zero legitimate use
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1262 — Microsoft

```text
https://micr0soft.top
```

- **Domain:** `micr0soft.top`
- **Technique:** Homoglyph typosquat on .top, sibling of micr0soft.work
- **Detection:** micr0soft registered across .top/.work this week — block the label on all TLDs
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1263 — Microsoft Hotmail/Live

```text
https://hotmailcoo.com
```

- **Domain:** `hotmailcoo.com`
- **Technique:** Hotmail typosquat with doubled-letter suffix
- **Detection:** Fuzzy-match hotmail with doubled/appended letters (hotmaill, hotmailcoo, hotmaililil)
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1264 — Microsoft Outlook / Copilot

```text
https://ai-outlook.com
```

- **Domain:** `ai-outlook.com`
- **Technique:** AI/Copilot-themed Outlook lure domain
- **Detection:** Hunt copilot|ai|m365copilot combined with outlook/office365 — the dominant 2026 lure theme
- **Source:** phishunt.io (newly registered Microsoft phishing domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1267 — Microsoft 365

```text
https://black-friday-angebote.s3.us-east-1.amazonaws.com
```

- **Domain:** `black-friday-angebote.s3.us-east-1.amazonaws.com`
- **Technique:** Stage-2 S3-hosted fake Adobe Acrobat page in a chain ending at a fake Microsoft identity-verification prompt
- **Detection:** Flag *.s3.*.amazonaws.com bucket hostnames serving HTML login/document pages; legitimate buckets rarely serve interactive auth UI
- **Source:** Threadlinqs intel (TL-2026-6716) — https://intel.threadlinqs.com/threat/TL-2026-6716
- **Status:** active
- **First seen:** 2026-11-23

### mfs-1268 — Microsoft 365

```text
https://universaltoken.cfd
```

- **Domain:** `universaltoken.cfd`
- **Technique:** EvilTokens device-code phishing — harvests Entra access/refresh tokens, bypassing password and MFA
- **Detection:** Hunt Entra sign-in logs for authenticationProtocol = deviceCode with a public client ID not used in your tenant
- **Source:** CyberSecurityNews (EvilTokens post-takedown resurgence) — https://cybersecuritynews.com/eviltokens-phishing/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1269 — Microsoft 365

```text
https://access-gate-knssk.b-cdn.net
```

- **Domain:** `access-gate-knssk.b-cdn.net`
- **Technique:** EvilTokens Bunny CDN 'access gate' redirector fronting device-code token theft
- **Detection:** Alert on *.b-cdn.net hostnames matching /(access|portal)-gate-[a-z0-9]{5}/ — randomized throwaway gates
- **Source:** CyberSecurityNews (EvilTokens post-takedown resurgence) — https://cybersecuritynews.com/eviltokens-phishing/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1270 — Microsoft 365

```text
https://access-gate-vyii4.b-cdn.net
```

- **Domain:** `access-gate-vyii4.b-cdn.net`
- **Technique:** EvilTokens CDN access-gate redirector to Microsoft device-code flow
- **Detection:** Same randomized access-gate-* pattern on Bunny CDN; block by regex rather than per-host
- **Source:** CyberSecurityNews (EvilTokens post-takedown resurgence) — https://cybersecuritynews.com/eviltokens-phishing/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1271 — Microsoft 365

```text
https://portal-gate-z2vxn.b-cdn.net
```

- **Domain:** `portal-gate-z2vxn.b-cdn.net`
- **Technique:** EvilTokens CDN 'portal gate' redirector to device-code token capture
- **Detection:** Third variant of the gate naming scheme; add portal-gate-* to the same regex block
- **Source:** CyberSecurityNews (EvilTokens post-takedown resurgence) — https://cybersecuritynews.com/eviltokens-phishing/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1272 — Microsoft 365 (Adobe document lure)

```text
https://document-cloud.acrobatsadobe.com
```

- **Domain:** `document-cloud.acrobatsadobe.com`
- **Technique:** Adobe-branded document lure fronting EvilTokens Microsoft device-code sign-in
- **Detection:** Watch brand-inverted Adobe typosquats (acrobatsadobe, adobesign.com.de) that terminate at microsoft.com/devicelogin
- **Source:** CyberSecurityNews (EvilTokens post-takedown resurgence) — https://cybersecuritynews.com/eviltokens-phishing/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1273 — Microsoft 365 (Adobe Sign lure)

```text
https://globusmedical.adobesign.com.de
```

- **Domain:** `globusmedical.adobesign.com.de`
- **Technique:** Victim-org subdomain on an adobesign typosquat, leading to M365 device-code token theft
- **Detection:** Alert on *.com.de and other double-suffix domains impersonating SaaS brands; target org name appears as the subdomain
- **Source:** CyberSecurityNews (EvilTokens post-takedown resurgence) — https://cybersecuritynews.com/eviltokens-phishing/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1274 — Microsoft 365

```text
https://secure-link-c96a.amcobisolutions.workers.dev/share/CPTq-Xg99BM
```

- **Domain:** `secure-link-c96a.amcobisolutions.workers.dev`
- **Technique:** Cloudflare Workers 'secure link' share page initiating EvilTokens device-code auth
- **Detection:** Block *.workers.dev hostnames matching /secure-link-[0-9a-f]{4}/ and paths under /share/; inspect for devicelogin handoff
- **Source:** CyberSecurityNews (EvilTokens post-takedown resurgence) — https://cybersecuritynews.com/eviltokens-phishing/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1275 — Microsoft 365 (fake e-sign lure)

```text
https://metro.yahoosign.com
```

- **Domain:** `metro.yahoosign.com`
- **Technique:** Fake 'Yahoo Sign' e-signature portal fronting M365 device-code token theft; victim org as subdomain
- **Detection:** yahoosign.com is not a Yahoo property — block the apex and all subdomains; same pattern as cisco/nike/porsche subdomains
- **Source:** CyberSecurityNews (EvilTokens post-takedown resurgence) — https://cybersecuritynews.com/eviltokens-phishing/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1276 — Microsoft 365 (fake e-sign lure)

```text
https://cisco.yahoosign.com
```

- **Domain:** `cisco.yahoosign.com`
- **Technique:** Victim-named subdomain on the EvilTokens yahoosign.com e-sign lure infrastructure
- **Detection:** Enumerate yahoosign.com subdomains in passive DNS to find which orgs are being targeted
- **Source:** CyberSecurityNews (EvilTokens post-takedown resurgence) — https://cybersecuritynews.com/eviltokens-phishing/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1277 — Microsoft 365 (fake e-sign lure)

```text
https://nike.yahoosign.com
```

- **Domain:** `nike.yahoosign.com`
- **Technique:** Victim-named subdomain on EvilTokens yahoosign.com infrastructure
- **Detection:** Block *.yahoosign.com wholesale; subdomain = targeted brand, useful for victim notification
- **Source:** CyberSecurityNews (EvilTokens post-takedown resurgence) — https://cybersecuritynews.com/eviltokens-phishing/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1278 — Microsoft 365 (fake e-sign lure)

```text
https://porsche.yahoosign.com
```

- **Domain:** `porsche.yahoosign.com`
- **Technique:** Victim-named subdomain on EvilTokens yahoosign.com infrastructure
- **Detection:** Same wildcard block; monitor for new subdomains as the actor rotates targets
- **Source:** CyberSecurityNews (EvilTokens post-takedown resurgence) — https://cybersecuritynews.com/eviltokens-phishing/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1279 — Microsoft 365

```text
https://link.m365cloud-microsoft.com
```

- **Domain:** `link.m365cloud-microsoft.com`
- **Technique:** Typosquat landing/redirector fronting a fake M365 sign-in flow
- **Detection:** Alert on newly resolving hosts matching /m365cloud|m365-cloud/ paired with the literal 'microsoft' token in the same label
- **Source:** phishunt (Google Safe Browsing) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1280 — Office 365

```text
https://kora-office365.com
```

- **Domain:** `kora-office365.com`
- **Technique:** Typosquat credential-harvest page
- **Detection:** Flag outbound HTTPS to any registered domain containing 'office365' that is not in Microsoft's published domain list
- **Source:** phishunt (Google Safe Browsing) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1281 — Microsoft 365 / Entra ID

```text
https://login.microsoftspros.com
```

- **Domain:** `login.microsoftspros.com`
- **Technique:** Typosquat apex with Microsoft-mimicking CDN/login subdomain set
- **Detection:** Hunt DNS for 'login.' + non-Microsoft apex returning Microsoft branding; cluster all siblings of microsoftspros[.]com
- **Source:** phishunt (Google Safe Browsing) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1282 — Microsoft 365 / Entra ID

```text
https://loginw.microsoftspros.com
```

- **Domain:** `loginw.microsoftspros.com`
- **Technique:** Typosquat login subdomain mimicking Microsoft auth hostnames
- **Detection:** Match hostnames beginning 'login'/'loginw' on apexes not owned by Microsoft
- **Source:** phishunt (Google Safe Browsing) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1283 — Microsoft Live / Microsoft account

```text
https://loginlive.microsoftspros.com
```

- **Domain:** `loginlive.microsoftspros.com`
- **Technique:** Typosquat impersonating login.live.com
- **Detection:** Alert on 'loginlive' label outside login.live.com
- **Source:** phishunt (Google Safe Browsing) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1284 — Microsoft account

```text
https://account.microsoftspros.com
```

- **Domain:** `account.microsoftspros.com`
- **Technique:** Typosquat account-portal clone
- **Detection:** Flag 'account.' subdomains on apexes containing 'microsoft' but not microsoft.com
- **Source:** phishunt (Google Safe Browsing) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1285 — Outlook / Exchange Online

```text
https://outlook.microsoftspros.com
```

- **Domain:** `outlook.microsoftspros.com`
- **Technique:** Typosquat Outlook webmail sign-in clone
- **Detection:** Hunt 'outlook.' subdomain on any apex other than Microsoft-owned zones
- **Source:** phishunt (Google Safe Browsing) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1286 — Azure AD / Entra ID

```text
https://aadcdn.microsoftspros.com
```

- **Domain:** `aadcdn.microsoftspros.com`
- **Technique:** Fake aadcdn host serving cloned Entra ID branding assets
- **Detection:** Any 'aadcdn' hostname not under aadcdn.msftauth.net / msauth.net is malicious by construction
- **Source:** phishunt (Google Safe Browsing) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1287 — Azure AD / Entra ID

```text
https://lgincdn.microsoftspros.com
```

- **Domain:** `lgincdn.microsoftspros.com`
- **Technique:** Fake logincdn asset host for AiTM sign-in clone
- **Detection:** Alert on 'lgincdn'/'logincdn' labels outside logincdn.msauth.net
- **Source:** phishunt (Google Safe Browsing) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1288 — Microsoft 365

```text
https://res.microsoftspros.com
```

- **Domain:** `res.microsoftspros.com`
- **Technique:** Fake res.cdn.office.net style resource host supporting the phish kit
- **Detection:** Correlate 'res.' asset hosts loaded by pages that also render Entra ID logos
- **Source:** phishunt (Google Safe Browsing) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1289 — Microsoft 365

```text
https://products.microsoftspros.com
```

- **Domain:** `products.microsoftspros.com`
- **Technique:** Lure/landing host in the microsoftspros typosquat cluster
- **Detection:** Block the whole microsoftspros[.]com zone via wildcard rather than per-host
- **Source:** phishunt (Google Safe Browsing) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1290 — OneDrive / Microsoft 365

```text
https://0nedrive2026docusign.info
```

- **Domain:** `0nedrive2026docusign.info`
- **Technique:** Homoglyph (0 for O) OneDrive + DocuSign dual-brand document lure
- **Detection:** Regex for digit-substituted brand labels: /0nedrive|0utlook|micr0soft/ in newly registered domains
- **Source:** phishunt (newly registered Microsoft domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-11-29

### mfs-1296 — Microsoft 365

```text
https://micrsoft-login.com
```

- **Domain:** `micrsoft-login.com`
- **Technique:** Character-omission typosquat (micrsoft) sign-in page
- **Detection:** Levenshtein distance <=2 from 'microsoft' on newly registered domains containing 'login'
- **Source:** PhishDestroy — https://phishdestroy.io/domain/micrsoft-login.com/
- **Status:** active
- **First seen:** 2026-11-20

### mfs-1297 — Microsoft account

```text
https://myaccount-signin.com
```

- **Domain:** `myaccount-signin.com`
- **Technique:** Brandless 'my account sign-in' lure page harvesting Microsoft credentials
- **Detection:** Flag brandless auth-keyword domains ('myaccount', 'signin', 'verify') that render Microsoft logos
- **Source:** PhishDestroy — https://phishdestroy.io/domain/myaccount-signin.com/
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1298 — Microsoft Office / Microsoft 365

```text
https://officeadmin2026.weebly.com
```

- **Domain:** `officeadmin2026.weebly.com`
- **Technique:** Weebly-hosted fake 'Microsoft Office Account' MFA-enrollment form (name, email, password, phone)
- **Detection:** Block/monitor *.weebly.com and *.wixsite.com subdomains containing 'office', 'admin', 'microsoft'
- **Source:** PhishDestroy — https://phishdestroy.io/domain/officeadmin2026.weebly.com/
- **Status:** active
- **First seen:** 2026-12-02

### mfs-1300 — Microsoft 365

```text
https://swisstowerant.com/mr98g6r
```

- **Domain:** `swisstowerant.com`
- **Technique:** MadApe device-code phishing kit — random short path, no password ever requested
- **Detection:** Hunt Entra ID sign-in logs for device-code auth (protocol 'deviceCode') from unexpected IPs/countries
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1301 — Microsoft 365

```text
https://neottdesign.com/85f81154f0
```

- **Domain:** `neottdesign.com`
- **Technique:** MadApe device-code phishing kit on hijacked/registered business domain
- **Detection:** Proxy-log regex for /^\/[a-f0-9]{10}$/ or /^\/[a-z0-9]{7}$/ single-segment paths on low-reputation business domains
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1302 — Microsoft 365

```text
https://autheti.com/8wqhikq
```

- **Domain:** `autheti.com`
- **Technique:** MadApe kit landing page; PDF lure leads here before Microsoft device-code prompt
- **Detection:** Alert on 'auth*' themed apexes registered via Dynadot in mid-2026 serving single short-path pages
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1303 — Microsoft 365

```text
https://displayresearchinc.org/2piireb
```

- **Domain:** `displayresearchinc.org`
- **Technique:** MadApe device-code kit hosted on spoofed-company domain
- **Detection:** Block the apex; MadApe reuses one apex for many victim-specific short paths
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1304 — Microsoft 365

```text
https://c2slogistics.online/udw36ea
```

- **Domain:** `c2slogistics.online`
- **Technique:** MadApe device-code kit, logistics-themed invoice lure
- **Detection:** Flag .online/.life/.mom apexes with a single 7-char path and SharePoint/OneDrive templates
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1305 — Microsoft 365

```text
https://goucairen.com
```

- **Domain:** `goucairen.com`
- **Technique:** MadApe root domain serving SharePoint/OneDrive/Teams sign-in templates
- **Detection:** Pivot on Dynadot registrations clustered mid-June to late-Aug 2026 with MadApe panel path /panel/login
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1306 — Microsoft 365

```text
https://intumedias.com
```

- **Domain:** `intumedias.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block apex; correlate with password-protected PDF/DOCX attachments in mail gateway
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1307 — Microsoft 365

```text
https://viraltruewealth.com
```

- **Domain:** `viraltruewealth.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Hunt for first-time-seen domain + device-code grant within 10 minutes in the same user session
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1308 — Microsoft 365

```text
https://industryspotlightreport.com
```

- **Domain:** `industryspotlightreport.com`
- **Technique:** MadApe kit, 'industry report' document lure to device-code flow
- **Detection:** Alert on report/newsletter-themed domains rendering a Microsoft sign-in prompt
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1309 — Microsoft 365

```text
https://excellcoatings.ca
```

- **Domain:** `excellcoatings.ca`
- **Technique:** MadApe kit on lookalike/abused SMB domain
- **Detection:** Block apex; watch for AiTM-free device-code consent events lacking a matching device registration
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1310 — Microsoft 365

```text
https://telesismgmt.com
```

- **Domain:** `telesismgmt.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Pivot on shared hosting IP across the 155-domain MadApe cluster
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1311 — Microsoft 365

```text
https://sonicweaversinc.com
```

- **Domain:** `sonicweaversinc.com`
- **Technique:** MadApe device-code phishing root domain, spoofed company name
- **Detection:** Flag 'inc'/'llc'/'group' suffixed domains with no web history serving Microsoft templates
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1312 — Microsoft 365

```text
https://nysndigital.com
```

- **Domain:** `nysndigital.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block apex; alert on Entra ID device-code sign-ins from datacenter ASNs
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1313 — Microsoft 365

```text
https://hvacpik.com
```

- **Domain:** `hvacpik.com`
- **Technique:** MadApe device-code phishing root domain, trade-services lure
- **Detection:** Block apex; hunt mail logs for PDF attachments linking to it
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1314 — Microsoft 365

```text
https://koenig-usa.com
```

- **Domain:** `koenig-usa.com`
- **Technique:** MadApe kit on domain spoofing a real manufacturer (Koenig)
- **Detection:** Watch for '-usa'/'-inc' appended to real brand names in newly registered domains
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1315 — Microsoft 365

```text
https://plymouthdentist.co
```

- **Domain:** `plymouthdentist.co`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block apex; .co TLD + local-business name + Microsoft sign-in template is a strong MadApe signal
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1322 — Office 365 / Exchange Online

```text
https://office365mailsecurity.com
```

- **Domain:** `office365mailsecurity.com`
- **Technique:** AiTM reverse-proxy sign-in page in an HR/benefits-lure campaign also targeting Okta
- **Detection:** Correlate the benefits-portal lure domains with this second-stage host; alert on Entra ID sign-ins with non-matching device + fresh session cookie
- **Source:** Datadog Security Labs — https://securitylabs.datadoghq.com/articles/investigating-an-aitm-phishing-campaign-m365-okta/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1323 — Microsoft 365

```text
https://authdocspro.com
```

- **Domain:** `authdocspro.com`
- **Technique:** Document-auth lure feeding ClickFix session hijacking / OAuth-consent abuse against M365
- **Detection:** Hunt for 'auth'+'doc' compound domains; pair with Entra ID audit for new enterprise-app consent grants
- **Source:** Threadlinqs (citing Huntress research) — https://intel.threadlinqs.com/threat/TL-2026-6905
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1324 — Microsoft 365

```text
https://eventcalender-schedule.com
```

- **Domain:** `eventcalender-schedule.com`
- **Technique:** Misspelled event/calendar invite lure to an M365 consent-phishing flow
- **Detection:** Flag misspelled calendar words ('calender') in domains; alert on OAuth apps requesting Mail.ReadWrite
- **Source:** Threadlinqs (citing Huntress research) — https://intel.threadlinqs.com/threat/TL-2026-6905
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1325 — Microsoft 365 / Entra ID

```text
https://logon.sharefileselfservices.cloud
```

- **Domain:** `logon.sharefileselfservices.cloud`
- **Technique:** OAuth token-theft campaign — fake file-share logon page requesting app consent
- **Detection:** Alert on 'logon.' hosts on .cloud TLDs; review Entra ID consent grants to unverified publishers
- **Source:** Cyber Press — https://cyberpress.org/microsoft-365-oauth-hijacking/
- **Status:** active
- **First seen:** 2026-11-28

### mfs-1326 — Microsoft 365 / Entra ID

```text
https://sso-services.com
```

- **Domain:** `sso-services.com`
- **Technique:** Generic 'SSO' branded consent/credential page in M365 OAuth hijacking operation
- **Detection:** Treat any non-corporate domain literally named 'sso-*' as suspect; cross-check with Google Cloud Storage check.html/captcha.html stagers
- **Source:** Cyber Press — https://cyberpress.org/microsoft-365-oauth-hijacking/
- **Status:** active
- **First seen:** 2026-11-28

### mfs-1327 — Microsoft 365 / Entra ID

```text
https://newcrowdcapital.com
```

- **Domain:** `newcrowdcapital.com`
- **Technique:** Finance-themed lure domain in the M365 OAuth token-theft chain
- **Detection:** Block apex; hunt mail for noreply-application-integration@google.com sender abuse used in the same chain
- **Source:** Cyber Press — https://cyberpress.org/microsoft-365-oauth-hijacking/
- **Status:** active
- **First seen:** 2026-11-28

### mfs-1328 — Microsoft 365

```text
https://darnel.nl
```

- **Domain:** `darnel.nl`
- **Technique:** Device-code phishing DGA redirector farm (~40 subdomains)
- **Detection:** Alert on apexes with high-entropy subdomain counts resolving to one IP; wildcard-block the zone
- **Source:** CircleID / WhoisXML API — https://circleid.com/posts/a-dns-infrastructure-analysis-of-a-microsoft-365-device-code-phishing-campaign
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1329 — Microsoft 365

```text
https://taskvault.nl
```

- **Domain:** `taskvault.nl`
- **Technique:** Random-host redirector farm fronting M365 device-code flow
- **Detection:** DNS analytics: flag .nl apexes with >10 random-label subdomains and no MX/web history
- **Source:** CircleID / WhoisXML API — https://circleid.com/posts/a-dns-infrastructure-analysis-of-a-microsoft-365-device-code-phishing-campaign
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1330 — Microsoft 365

```text
https://horizoralabs.com
```

- **Domain:** `horizoralabs.com`
- **Technique:** Device-code phishing infrastructure using spoofed company-name subdomains
- **Detection:** Subdomains named after your own org on a third-party apex = targeted lure; alert on <yourbrand>.*.com
- **Source:** CircleID / WhoisXML API — https://circleid.com/posts/a-dns-infrastructure-analysis-of-a-microsoft-365-device-code-phishing-campaign
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1331 — Microsoft 365

```text
https://trenix.nl
```

- **Domain:** `trenix.nl`
- **Technique:** Mixed random/company-name subdomain redirector farm for device-code phishing
- **Detection:** Wildcard-block the apex; pivot on shared NS and registrar
- **Source:** CircleID / WhoisXML API — https://circleid.com/posts/a-dns-infrastructure-analysis-of-a-microsoft-365-device-code-phishing-campaign
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1332 — Microsoft 365

```text
https://ventoraco.com
```

- **Domain:** `ventoraco.com`
- **Technique:** Spoofed-company-name subdomain farm feeding M365 device-code prompts
- **Detection:** Hunt for 12+ org-named subdomains under one unknown apex
- **Source:** CircleID / WhoisXML API — https://circleid.com/posts/a-dns-infrastructure-analysis-of-a-microsoft-365-device-code-phishing-campaign
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1333 — Microsoft 365

```text
https://firmtix.com
```

- **Domain:** `firmtix.com`
- **Technique:** Device-code phishing host active in observed DNS query bursts
- **Detection:** Block apex; alert on short burst of first-time DNS queries followed by a device-code grant
- **Source:** CircleID / WhoisXML API — https://circleid.com/posts/a-dns-infrastructure-analysis-of-a-microsoft-365-device-code-phishing-campaign
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1334 — Microsoft 365

```text
https://nextaragroup.app
```

- **Domain:** `nextaragroup.app`
- **Technique:** Typosquat cluster member (.app) used in M365 device-code phishing
- **Detection:** Block all three nexara/nextara variants together — registered same day
- **Source:** CircleID / WhoisXML API — https://circleid.com/posts/a-dns-infrastructure-analysis-of-a-microsoft-365-device-code-phishing-campaign
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1335 — Microsoft 365

```text
https://nexaragroups.com
```

- **Domain:** `nexaragroups.com`
- **Technique:** Typosquat variant in the same device-code phishing registration batch
- **Detection:** Pivot on identical WHOIS creation timestamp across TLDs (.app/.com/.in)
- **Source:** CircleID / WhoisXML API — https://circleid.com/posts/a-dns-infrastructure-analysis-of-a-microsoft-365-device-code-phishing-campaign
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1336 — Microsoft 365

```text
https://nexaragroups.in
```

- **Domain:** `nexaragroups.in`
- **Technique:** Typosquat variant in the same device-code phishing registration batch
- **Detection:** Blocklist by apex pattern 'nexaragroup*' across all TLDs
- **Source:** CircleID / WhoisXML API — https://circleid.com/posts/a-dns-infrastructure-analysis-of-a-microsoft-365-device-code-phishing-campaign
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1337 — Microsoft 365

```text
https://couglesrecycilng.mom
```

- **Domain:** `couglesrecycilng.mom`
- **Technique:** Letter-transposition typosquat ('recycilng') of a real firm, used for device-code phishing
- **Detection:** Flag transposed-consonant lookalikes of supplier names on novelty TLDs (.mom/.icu/.sbs/.cfd)
- **Source:** CircleID / WhoisXML API — https://circleid.com/posts/a-dns-infrastructure-analysis-of-a-microsoft-365-device-code-phishing-campaign
- **Status:** active
- **First seen:** 2026-11-21

### mfs-1338 — Microsoft 365

```text
http://162.120.17.69:8080
```

- **Domain:** `162.120.17.69:8080`
- **Technique:** Bare-IP redirector in the Microsoft 365 outage (incident EX1550543) credential-phishing chain
- **Detection:** Block HTTP to bare IPs on non-standard ports (8080) from mail-click traffic; pair with SendGrid click-tracking referrers
- **Source:** Microsoft Threat Intelligence — https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/
- **Status:** active
- **First seen:** 2026-11-16

### mfs-1339 — Microsoft 365

```text
https://service-microsoft-panel.observer
```

- **Domain:** `service-microsoft-panel.observer`
- **Technique:** Typosquat/brand-impersonation domain posing as a Microsoft support/admin panel for credential capture
- **Detection:** Alert on DNS/proxy requests to any newly observed domain matching /(microsoft|m365|office365).*panel/ on rare TLDs like .observer
- **Source:** phishunt.io (newly registered Microsoft impersonations) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-02

### mfs-1340 — Microsoft Outlook

```text
https://outlookmsp.org
```

- **Domain:** `outlookmsp.org`
- **Technique:** Typosquat domain impersonating Outlook/MSP mail portal for credential harvesting
- **Detection:** Hunt proxy logs for 'outlook'-prefixed second-level domains that are not in the microsoft.com/office.com allowlist and are <30 days old
- **Source:** phishunt.io (newly registered Microsoft impersonations) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-02

### mfs-1341 — Microsoft Office 365

```text
https://office365-verify.top
```

- **Domain:** `office365-verify.top`
- **Technique:** Typosquat 'verify your account' credential-phishing domain on cheap .top TLD
- **Detection:** Block/alert on *office365*|*m365* hostnames on .top/.icu/.sbs/.cfd TLDs; these are never Microsoft-owned
- **Source:** phishunt.io (newly registered Microsoft impersonations) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-02

### mfs-1342 — Microsoft Office 365

```text
https://office365-login.top
```

- **Domain:** `office365-login.top`
- **Technique:** Fake Office 365 sign-in page on typosquat .top domain
- **Detection:** Sentinel/Defender: flag HTTP POSTs to non-Microsoft hosts containing both 'office365' and 'login' in the FQDN
- **Source:** phishunt.io (newly registered Microsoft impersonations) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-02

### mfs-1343 — Microsoft

```text
https://microsoftindia.org
```

- **Domain:** `microsoftindia.org`
- **Technique:** Brand-impersonation domain (regional Microsoft lure) used for credential/support scam pages
- **Detection:** Flag newly registered domains beginning 'microsoft' + country/region token; compare WHOIS registrant against Microsoft's known registrars (MarkMonitor/CSC)
- **Source:** phishunt.io (newly registered Microsoft impersonations) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-02

### mfs-1344 — Microsoft

```text
https://microsoftgy.com
```

- **Domain:** `microsoftgy.com`
- **Technique:** Typosquat brand domain for Microsoft account credential harvesting
- **Detection:** Levenshtein/typosquat scoring against 'microsoft.com' on newly registered domain feeds; alert on distance <=3
- **Source:** phishunt.io (newly registered Microsoft impersonations) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-02

### mfs-1345 — Microsoft Azure / Entra ID

```text
https://microsoftazurecloud.com
```

- **Domain:** `microsoftazurecloud.com`
- **Technique:** Azure/Entra-themed brand-impersonation domain for admin credential phishing
- **Detection:** High-priority alert for Global Admin/Entra admin users resolving any non-Microsoft FQDN containing 'azure'+'microsoft'
- **Source:** phishunt.io (newly registered Microsoft impersonations) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-02

### mfs-1346 — Microsoft

```text
https://microsoftagentur.com
```

- **Domain:** `microsoftagentur.com`
- **Technique:** German-language 'Microsoft agency' brand-impersonation domain for credential/support lure
- **Detection:** Hunt for localized brand suffixes (agentur, servis, iletisim, seguranca) appended to 'microsoft' in NRD feeds
- **Source:** phishunt.io (newly registered Microsoft impersonations) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-02

### mfs-1347 — Microsoft

```text
https://microsoft-support.cloud
```

- **Domain:** `microsoft-support.cloud`
- **Technique:** Fake Microsoft support portal / tech-support lure leading to sign-in capture
- **Detection:** Block 'microsoft-support*' on non-Microsoft TLDs; correlate with inbound mail containing support callback numbers
- **Source:** phishunt.io (newly registered Microsoft impersonations) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-02

### mfs-1348 — Microsoft Hotmail / Live

```text
https://hotmail123.com
```

- **Domain:** `hotmail123.com`
- **Technique:** Typosquat consumer webmail sign-in page for Microsoft account credential theft
- **Detection:** Alert on resolution of hotmail/live lookalikes outside live.com, hotmail.com, outlook.com
- **Source:** phishunt.io (newly registered Microsoft impersonations) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-02

### mfs-1349 — Microsoft Outlook

```text
https://0utlook.xyz
```

- **Domain:** `0utlook.xyz`
- **Technique:** Homoglyph typosquat (zero-for-o) hosting a fake Outlook web sign-in
- **Detection:** Regex hunt for digit-substituted brand strings: /0utlook|0ffice|micr0soft|0nedrive/ in DNS and URL telemetry
- **Source:** phishunt.io (newly registered Microsoft impersonations) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-02

### mfs-1361 — Microsoft 365 (DocuSign-themed lure)

```text
https://cumminslogistic.kemalradio.com
```

- **Domain:** `cumminslogistic.kemalradio.com`
- **Technique:** MadApe phishing kit host — DocuSign-themed page funnels victim to microsoft.com/devicelogin for device-code token theft
- **Detection:** Hunt for /api/code/entered and /api/code/status/<ID> backend calls, and alert on Entra device-code auth not preceded by a known admin task
- **Source:** Aegis AI Threat Watch (MadApe kit, Group-IB research) — https://www.aegisai.com/threat-watch/madape-device-code-phishing-microsoft-365
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1362 — Microsoft 365

```text
https://householdwares.co
```

- **Domain:** `householdwares.co`
- **Technique:** Device-code phishing (MadApe PhaaS kit) — lure page pushes victim to real microsoft.com/devicelogin to surrender an OAuth token
- **Detection:** Alert on Entra ID sign-ins with authenticationProtocol=deviceCode where the user has no legitimate device-enrollment workflow; hunt proxy logs for householdwares.co
- **Source:** ThreadLinqs Intelligence (MadApe kit analysis) — https://intel.threadlinqs.com/threat/TL-2026-7067
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1363 — Microsoft

```text
http://microsoft-telemetry.at
```

- **Domain:** `microsoft-telemetry.at`
- **Technique:** Typosquat/brand-impersonation domain serving Microsoft credential-harvest page
- **Detection:** Block *.at Microsoft-branded registrations; flag HTTP POSTs to non-Microsoft hosts containing 'login.srf' or UPN-shaped form fields
- **Source:** Phishunt live feed — https://phishunt.io/feed/
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1364 — Microsoft Teams / SharePoint Online

```text
https://teams.microsoftonline-sharepoint.online
```

- **Domain:** `teams.microsoftonline-sharepoint.online`
- **Technique:** Subdomain-prefix typosquat ('microsoftonline-sharepoint') hosting fake Teams/SharePoint sign-in
- **Detection:** Regex hunt for hostnames matching microsoftonline[-.] where the registrable domain is not microsoft.com/microsoftonline.com
- **Source:** Phishunt live feed — https://phishunt.io/feed/
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1365 — Microsoft OneDrive

```text
https://canada.com-microsoft-onedrive.ca
```

- **Domain:** `canada.com-microsoft-onedrive.ca`
- **Technique:** 'com-' prefix deceptive-path typosquat — reads as canada.com but resolves to com-microsoft-onedrive.ca
- **Detection:** Alert on any hostname containing the label 'com-microsoft' or 'com-microsoftonline'; these are always deceptive
- **Source:** Phishunt live feed — https://phishunt.io/feed/
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1377 — Microsoft 365

```text
https://m365-serviceauth.network
```

- **Domain:** `m365-serviceauth.network`
- **Technique:** Brand+keyword typosquat ('m365' + 'serviceauth') newly registered for credential harvesting
- **Detection:** Block newly registered domains matching ^m365[-.].*(auth|login|service) across non-mainstream TLDs (.network, .sbs, .cfd)
- **Source:** PhishPin — https://www.phishpin.com/phishing/microsoft365
- **Status:** active
- **First seen:** 2026-11-28

### mfs-1378 — Microsoft 365

```text
https://microsoft.dropcloud.it
```

- **Domain:** `microsoft.dropcloud.it`
- **Technique:** Hidden-subdomain trick — 'microsoft' placed as the leftmost label of an unrelated domain so the brand shows first in mobile URL bars
- **Detection:** Alert when the leftmost DNS label is a Microsoft brand token but the registrable domain is not microsoft.com/microsoftonline.com
- **Source:** PhishPin — https://www.phishpin.com/phishing/microsoft365
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1379 — Microsoft account / Microsoft 365

```text
https://microsoft.account.trustedentity.com
```

- **Domain:** `microsoft.account.trustedentity.com`
- **Technique:** Multi-label subdomain stacking ('microsoft.account.') on an attacker-owned domain to mimic account.microsoft.com
- **Detection:** Hunt DNS/proxy for FQDNs where Microsoft brand labels appear left of a non-Microsoft eTLD+1
- **Source:** PhishPin — https://www.phishpin.com/phishing/microsoft365
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1380 — Microsoft 365

```text
https://microsoftuk.co
```

- **Domain:** `microsoftuk.co`
- **Technique:** Brand + country-code typosquat on .co serving Microsoft-branded sign-in content
- **Detection:** Flag brand+geo permutations (microsoft{uk,us,au,ca,de}) on .co/.cc/.io at NRD ingestion
- **Source:** PhishPin — https://www.phishpin.com/phishing/microsoft365
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1381 — Microsoft account

```text
https://ms-account.help
```

- **Domain:** `ms-account.help`
- **Technique:** Abbreviated-brand ('ms-account') lookalike on a support-themed .help TLD, newly registered
- **Detection:** Treat .help/.support/.live NRDs containing 'ms-', 'msft', 'm365' as block-on-sight for mail links
- **Source:** PhishPin — https://www.phishpin.com/phishing/microsoft-account
- **Status:** active
- **First seen:** 2026-11-27

### mfs-1382 — Microsoft account

```text
https://myaccount.services
```

- **Domain:** `myaccount.services`
- **Technique:** Generic-portal lookalike mimicking myaccount.microsoft.com with no brand string to typosquat-detect
- **Detection:** Alert on 'myaccount'/'myprofile'/'myapps' as the full registrable label on .services/.site/.online TLDs
- **Source:** PhishPin — https://www.phishpin.com/phishing/microsoft-account
- **Status:** active
- **First seen:** 2026-11-27

### mfs-1383 — Hotmail / Microsoft Live

```text
https://hotmaal.sex
```

- **Domain:** `hotmaal.sex`
- **Technique:** Hotmail homoglyph/double-vowel typosquat on an abuse-prone TLD
- **Detection:** Levenshtein-1 fuzzy matching on 'hotmail'/'outlook' at NRD feed ingestion; block .sex/.mom/.cfd outright
- **Source:** PhishPin — https://www.phishpin.com/phishing/outlook
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1384 — Outlook / Microsoft 365

```text
https://ionos-outlook.firebaseapp.com
```

- **Domain:** `ionos-outlook.firebaseapp.com`
- **Technique:** Co-branded hoster+Outlook webmail lure on free Google Firebase hosting
- **Detection:** Alert on *.firebaseapp.com / *.web.app subdomains containing outlook|office|onedrive|owa — never legitimate Microsoft auth
- **Source:** PhishPin — https://www.phishpin.com/phishing/outlook
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1385 — Outlook / Microsoft 365

```text
https://microsoft-outlook-authen.df.r.appspot.com
```

- **Domain:** `microsoft-outlook-authen.df.r.appspot.com`
- **Technique:** Google App Engine (appspot.com) hosted fake Outlook authentication page
- **Detection:** Block *.appspot.com subdomains matching microsoft|outlook|authen|login at the mail gateway and proxy
- **Source:** PhishPin — https://www.phishpin.com/phishing/outlook
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1386 — OneDrive / Microsoft 365

```text
https://onedrive.xn--microsoftonlne-wlb.com
```

- **Domain:** `onedrive.xn--microsoftonlne-wlb.com`
- **Technique:** Punycode/IDN homoglyph of 'microsoftonline' with a 'onedrive' subdomain for document-share credential theft
- **Detection:** Alert on any xn-- labelled domain whose Unicode form fuzzy-matches microsoftonline/microsoft; disable IDN display in browsers via policy
- **Source:** PhishPin — https://www.phishpin.com/phishing/onedrive
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1387 — OneDrive / Office 365

```text
https://onedrive-secure-office365.el.r.appspot.com
```

- **Domain:** `onedrive-secure-office365.el.r.appspot.com`
- **Technique:** Keyword-stuffed OneDrive/Office365 'secure document' page on Google App Engine
- **Detection:** Proxy rule: any host with two or more Microsoft brand tokens and a free-hosting eTLD+1 (appspot/web.app/pages.dev/workers.dev)
- **Source:** PhishPin — https://www.phishpin.com/phishing/onedrive
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1388 — OneDrive / Microsoft 365

```text
https://onedrive.com.secure.login.ru.champteks.us
```

- **Domain:** `onedrive.com.secure.login.ru.champteks.us`
- **Technique:** Deep subdomain spoof embedding 'onedrive.com.secure.login' to the left of the real registrable domain
- **Detection:** Detect FQDNs containing '.com.' mid-string, or >4 labels with brand tokens; truncate-and-compare eTLD+1 against allowlist
- **Source:** PhishPin — https://www.phishpin.com/phishing/onedrive
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1389 — OneDrive

```text
https://one-drive.app
```

- **Domain:** `one-drive.app`
- **Technique:** Hyphen-split OneDrive lookalike on .app, newly registered and staged for file-share credential lures
- **Detection:** Normalize hyphens/dots before brand matching on NRD feeds so 'one-drive' and 'onedrive' both hit
- **Source:** PhishPin — https://www.phishpin.com/phishing/onedrive
- **Status:** active
- **First seen:** 2026-11-19

### mfs-1390 — SharePoint / Microsoft 365

```text
https://sharepointconnect.online
```

- **Domain:** `sharepointconnect.online`
- **Technique:** SharePoint brand + bait word ('connect') on .online, newly registered for shared-document sign-in lures
- **Detection:** Block NRDs matching sharepoint(connect|secure|docs|share|view) on .online/.site/.cloud
- **Source:** PhishPin — https://www.phishpin.com/phishing/sharepoint
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1391 — SharePoint

```text
https://shareprint.club
```

- **Domain:** `shareprint.club`
- **Technique:** One-character SharePoint typosquat ('shareprint') on .club
- **Detection:** Levenshtein-1 scan for 'sharepoint' across NRD feeds; .club/.icu/.sbs warrant automatic quarantine
- **Source:** PhishPin — https://www.phishpin.com/phishing/sharepoint
- **Status:** active
- **First seen:** 2026-11-29

### mfs-1392 — SharePoint

```text
https://sharepoint8.com
```

- **Domain:** `sharepoint8.com`
- **Technique:** Brand + digit-suffix typosquat registered for SharePoint document-share phishing
- **Detection:** Alert on Microsoft brand tokens followed by 1-3 digits (sharepoint8, office365max, microsoft72000)
- **Source:** PhishPin — https://www.phishpin.com/phishing/sharepoint
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1393 — SharePoint / Microsoft 365

```text
https://mesharepoint.com
```

- **Domain:** `mesharepoint.com`
- **Technique:** Prefix-padded SharePoint lookalike hosting a credential-harvesting document portal
- **Detection:** Substring-match 'sharepoint' anywhere in the registrable label, not just prefix, in DNS RPZ rules
- **Source:** PhishPin — https://www.phishpin.com/phishing/sharepoint
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1394 — SharePoint / Microsoft 365

```text
https://sharepointle.com
```

- **Domain:** `sharepointle.com`
- **Technique:** Appended-character SharePoint typosquat serving fake file-access sign-in
- **Detection:** Fuzzy brand matching with edit distance <=2 on 'sharepoint'; block at resolver
- **Source:** PhishPin — https://www.phishpin.com/phishing/sharepoint
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1395 — SharePoint / Microsoft 365

```text
https://sharepointin.com
```

- **Domain:** `sharepointin.com`
- **Technique:** Appended-character SharePoint typosquat used for shared-folder credential phishing
- **Detection:** Same edit-distance rule as sharepointle.com; also alert on parked->live transitions for these domains
- **Source:** PhishPin — https://www.phishpin.com/phishing/sharepoint
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1396 — Microsoft Teams

```text
https://msteamssinvites.help
```

- **Domain:** `msteamssinvites.help`
- **Technique:** Teams meeting-invite lure domain ('msteamssinvites') on .help, newly registered
- **Detection:** Block NRDs matching ms?teams.*(invite|meeting|join) — extends your existing msteamsjoinmeetinginvite* cluster
- **Source:** PhishPin — https://www.phishpin.com/phishing/microsoft-teams
- **Status:** active
- **First seen:** 2026-11-28

### mfs-1397 — Microsoft Teams

```text
https://microsoftteams.click
```

- **Domain:** `microsoftteams.click`
- **Technique:** Exact brand name on the abuse-prone .click TLD for Teams sign-in redirection
- **Detection:** Policy-block .click/.icu/.cfd/.sbs organization-wide; exact-brand-on-cheap-TLD is near-100% malicious
- **Source:** PhishPin — https://www.phishpin.com/phishing/microsoft-teams
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1398 — Microsoft Teams

```text
https://microsoftteams-101.com
```

- **Domain:** `microsoftteams-101.com`
- **Technique:** Brand + numeric suffix domain posing as a Teams onboarding/training portal to collect Entra credentials
- **Detection:** Alert on brand + '-1xx'/'-101'/'-help' suffix patterns in NRD and CT-log feeds
- **Source:** PhishPin — https://www.phishpin.com/phishing/microsoft-teams
- **Status:** active
- **First seen:** 2026-11-24

### mfs-1399 — Microsoft Teams / Microsoft 365

```text
https://teams-microsoft-online.com
```

- **Domain:** `teams-microsoft-online.com`
- **Technique:** Reordered brand-token typosquat combining 'teams', 'microsoft' and 'online' to mimic login.microsoftonline.com
- **Detection:** Tokenize hostnames on hyphens and flag any host containing >=2 of {microsoft, teams, online, login, office}
- **Source:** PhishPin — https://www.phishpin.com/phishing/microsoft-teams
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1400 — Microsoft Teams

```text
https://teams-microsoft-org-l-team-19-dgay3ry6nj9bc.glitch.me
```

- **Domain:** `teams-microsoft-org-l-team-19-dgay3ry6nj9bc.glitch.me`
- **Technique:** Teams-themed phishing page on free Glitch hosting with randomized project slug
- **Detection:** Block *.glitch.me at the proxy; alert on any free-PaaS subdomain containing 'teams'+'microsoft'
- **Source:** PhishPin — https://www.phishpin.com/phishing/microsoft-teams
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1401 — Microsoft Teams

```text
https://app-msteams.com.cn
```

- **Domain:** `app-msteams.com.cn`
- **Technique:** 'app-msteams' lookalike on .com.cn posing as the Teams desktop app download/sign-in
- **Detection:** Alert on Microsoft brand tokens under .com.cn/.cn/.ru eTLDs; Microsoft Teams never signs in off these
- **Source:** PhishPin — https://www.phishpin.com/phishing/microsoft-teams
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1402 — Microsoft Azure / Entra ID

```text
https://msn-azure-portal.firebaseapp.com
```

- **Domain:** `msn-azure-portal.firebaseapp.com`
- **Technique:** Fake Azure portal sign-in on free Firebase hosting targeting admin credentials
- **Detection:** High-priority alert on any 'azure-portal'/'portal-azure' string outside *.azure.com — likely a Global Admin target
- **Source:** PhishPin — https://www.phishpin.com/phishing/azure
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1403 — Microsoft Azure / Entra ID

```text
https://msn-azure-portal.web.app
```

- **Domain:** `msn-azure-portal.web.app`
- **Technique:** Same fake Azure portal kit mirrored on Firebase's web.app domain for takedown resilience
- **Detection:** Correlate identical page hashes across *.web.app and *.firebaseapp.com to find mirrored kits
- **Source:** PhishPin — https://www.phishpin.com/phishing/azure
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1404 — Microsoft Azure / Microsoft 365

```text
https://365-azure.com
```

- **Domain:** `365-azure.com`
- **Technique:** Brand-mashup typosquat ('365-azure') for Entra ID credential harvesting
- **Detection:** Flag hostnames combining '365' with azure|office|microsoft|login at resolver level
- **Source:** PhishPin — https://www.phishpin.com/phishing/azure
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1405 — Microsoft Azure

```text
https://wendralo-azure.life
```

- **Domain:** `wendralo-azure.life`
- **Technique:** Random-word + brand ('wendralo-azure') NRD on .life — typical algorithmically generated bulk-registration pattern
- **Detection:** Alert on <nonsense-word>-<brand> patterns on .life/.sbs/.cfd; these register in bulk from one registrar account
- **Source:** PhishPin — https://www.phishpin.com/phishing/azure
- **Status:** active
- **First seen:** 2026-11-26

### mfs-1406 — Microsoft Support / Microsoft account

```text
https://microsoftsupport.be
```

- **Domain:** `microsoftsupport.be`
- **Technique:** Fake Microsoft Support portal on a .be ccTLD funnelling victims to an account sign-in
- **Detection:** Alert on 'microsoftsupport'/'microsoft-support' across all ccTLDs; pair with tech-support-scam call-back indicators
- **Source:** PhishPin — https://www.phishpin.com/phishing/microsoft-support
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1407 — Microsoft Support / Microsoft 365

```text
https://click5.microsoftsupportcenter.digital
```

- **Domain:** `click5.microsoftsupportcenter.digital`
- **Technique:** Numbered click-tracker subdomain ('click5') on a fake Microsoft support-center domain — per-victim link tracking
- **Detection:** Hunt for click[0-9]+ / url[0-9]+ / em[0-9]+ subdomains on brand-lookalike domains; indicates ESP-style campaign tooling
- **Source:** PhishPin — https://www.phishpin.com/phishing/microsoft-support
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1408 — Microsoft Support / Microsoft account

```text
https://microsoft-support.website
```

- **Domain:** `microsoft-support.website`
- **Technique:** Hyphenated Microsoft support lookalike on the .website TLD
- **Detection:** Block .website/.site/.online NRDs containing 'microsoft'; no legitimate Microsoft property uses them
- **Source:** PhishPin — https://www.phishpin.com/phishing/microsoft-support
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1430 — Microsoft OneDrive

```text
https://wahat-ipp.sa-onedrive.com
```

- **Domain:** `wahat-ipp.sa-onedrive.com`
- **Technique:** OneDrive-branded apex (sa-onedrive.com) with org-specific subdomain hosting document-share credential lure
- **Detection:** Block *.sa-onedrive.com; flag apexes ending in '-onedrive.com'
- **Source:** phishunt.io live feed — https://phishunt.io/feed.txt
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1431 — Microsoft Outlook

```text
https://outlook.live
```

- **Domain:** `outlook.live`
- **Technique:** Registrable lookalike of outlook.live.com — brand-exact typosquat (GoDaddy-registered, not Microsoft)
- **Detection:** Blocklist the apex 'outlook.live'; legitimate Microsoft traffic only uses outlook.live.com
- **Source:** PhishDestroy — https://phishdestroy.io/domain/outlook.live/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1432 — Microsoft 365

```text
https://uttarafoundationbd.microsoftlab.net
```

- **Domain:** `uttarafoundationbd.microsoftlab.net`
- **Technique:** Lookalike apex 'microsoftlab.net' with victim-org-named subdomain serving a Microsoft credential-capture sign-in page
- **Detection:** Alert on any resolution/TLS SNI for *.microsoftlab.net; flag Let's Encrypt certs for 'microsoft*' labels hosted on AS133070 (EBN HOST, Bangladesh, 115.187.18.121)
- **Source:** phishunt.io (urlscan.io corroborated, score 70/high, password field observed) — https://phishunt.io/feed.csv
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1433 — Microsoft 365

```text
http://360bh-microsoft.com
```

- **Domain:** `360bh-microsoft.com`
- **Technique:** Tenant-branded typosquat ('360bh' = 360 Behavioral Health) hosting a fake Microsoft sign-in; sibling of previously seen 360behavioralhealth-microsoft.com
- **Detection:** Hunt newly registered domains matching ^<customer-abbrev>-microsoft\.com$ and alert on outbound to them from mail-click telemetry
- **Source:** TweetFeed / @Malwarehunterr (X) — https://x.com/Malwarehunterr/status/2128780820903252267
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1434 — Microsoft 365

```text
http://360bh-microsoft.com/ws
```

- **Domain:** `360bh-microsoft.com`
- **Technique:** Credential-relay/WebSocket endpoint ('/ws') of the 360bh-microsoft.com AiTM phishing kit
- **Detection:** Proxy-log rule: WebSocket upgrade requests to /ws on non-Microsoft hosts containing 'microsoft' in the domain label
- **Source:** TweetFeed / @Malwarehunterr (X) — https://x.com/Malwarehunterr/status/2128780820903252267
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1435 — Microsoft 365

```text
http://concentra.mountmykey.com
```

- **Domain:** `concentra.mountmykey.com`
- **Technique:** Victim-tenant-named subdomain on an unrelated apex ('mountmykey.com') serving a branded Microsoft sign-in lure
- **Detection:** Flag subdomains equal to your own company name on apexes you do not own; correlate with first-seen DNS <7 days
- **Source:** TweetFeed / @TheM3gatr0n (X) — https://x.com/TheM3gatr0n/status/2128403055179956707
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1436 — Microsoft Teams

```text
http://teams03eu.com
```

- **Domain:** `teams03eu.com`
- **Technique:** Numbered typosquat cluster used for fake Teams meeting-join / sign-in pages
- **Detection:** Regex block on ^teams\d{2}eu\.com$ and enumerate the full 01-09 range; all share registration batch
- **Source:** TweetFeed / @_SEAL_Org (X) — https://x.com/_SEAL_Org/status/2127905693919265262
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1437 — Microsoft Teams

```text
http://teams06eu.com
```

- **Domain:** `teams06eu.com`
- **Technique:** Numbered typosquat cluster used for fake Teams meeting-join / sign-in pages
- **Detection:** Regex block on ^teams\d{2}eu\.com$; pivot on shared NS/registrar creation timestamp
- **Source:** TweetFeed / @_SEAL_Org (X) — https://x.com/_SEAL_Org/status/2127905693919265262
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1438 — Microsoft Teams

```text
http://teams07eu.com
```

- **Domain:** `teams07eu.com`
- **Technique:** Numbered typosquat cluster used for fake Teams meeting-join / sign-in pages
- **Detection:** Regex block on ^teams\d{2}eu\.com$; alert on Teams-themed external links not under teams.microsoft.com
- **Source:** TweetFeed / @_SEAL_Org (X) — https://x.com/_SEAL_Org/status/2127905693919265262
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1439 — Microsoft Teams

```text
http://teamsonline.co
```

- **Domain:** `teamsonline.co`
- **Technique:** Brand-name squat impersonating the Teams web client sign-in
- **Detection:** Block 'teams*' second-level labels on .co/.online/.pro TLDs; only teams.microsoft.com and *.teams.microsoft.com are legitimate
- **Source:** TweetFeed / @_SEAL_Org (X) — https://x.com/_SEAL_Org/status/2127905701590659521
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1440 — Microsoft Office 365

```text
https://wallpaperartisan.co.id/wp-admin/office/index.html
```

- **Domain:** `wallpaperartisan.co.id`
- **Technique:** O365 credential-harvest kit dropped into /wp-admin/ of a compromised WordPress site
- **Detection:** Hunt proxy logs for URI pattern '/wp-admin/office/index.html' and '/wp-*/office/' on any third-party host
- **Source:** PhishStats (via TweetFeed) — https://x.com/PhishStats/status/2127402651335713160
- **Status:** active
- **First seen:** 2026-11-30

### mfs-1441 — Microsoft OneDrive

```text
https://onedrive.new-projctdocz.cfd
```

- **Domain:** `onedrive.new-projctdocz.cfd`
- **Technique:** Fake OneDrive document-share portal on a misspelled .cfd apex ('projctdocz') leading to a Microsoft sign-in prompt
- **Detection:** Block 'onedrive.' subdomains on non-Microsoft apexes; prioritise .cfd/.sbs/.icu TLDs with doc/share keywords
- **Source:** TweetFeed / @ShadowOpCode (X) — https://x.com/ShadowOpCode/status/2125635575982293258
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1442 — Microsoft Teams

```text
http://microosoft-teams.com
```

- **Domain:** `microosoft-teams.com`
- **Technique:** Typosquat (doubled 'o') in a Teams-themed credential/social-engineering cluster
- **Detection:** Levenshtein distance <=2 from 'microsoft-teams.com' on newly registered domains
- **Source:** TweetFeed / @_SEAL_Org (X) — https://x.com/_SEAL_Org/status/2122798547468730503
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1443 — Microsoft Teams

```text
http://microsof-teans.com
```

- **Domain:** `microsof-teans.com`
- **Technique:** Typosquat ('teans' for 'teams') in the same Teams impersonation cluster
- **Detection:** Block domains containing 'tean' adjacent to 'microsof'; pivot on shared registrar batch
- **Source:** TweetFeed / @_SEAL_Org (X) — https://x.com/_SEAL_Org/status/2122798547468730503
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1444 — Microsoft Teams

```text
http://microsoft-teans.com
```

- **Domain:** `microsoft-teans.com`
- **Technique:** Typosquat ('teans' for 'teams') serving Teams-branded sign-in lures
- **Detection:** Homoglyph/keyboard-adjacency rule for m/n substitution in 'teams'
- **Source:** TweetFeed / @_SEAL_Org (X) — https://x.com/_SEAL_Org/status/2122798547468730503
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1445 — Microsoft Teams

```text
http://microsot-teams.com
```

- **Domain:** `microsot-teams.com`
- **Technique:** Typosquat (dropped 'f') in Teams impersonation cluster
- **Detection:** Alert on 'microsot'/'micrsoft'/'microsof' substrings in any resolved domain
- **Source:** TweetFeed / @_SEAL_Org (X) — https://x.com/_SEAL_Org/status/2122798547468730503
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1446 — Microsoft Teams

```text
http://teams-micrsoft.com
```

- **Domain:** `teams-micrsoft.com`
- **Technique:** Transposed-character typosquat ('micrsoft') with Teams prefix
- **Detection:** Blocklist 'micrsoft' as a literal substring — zero legitimate use
- **Source:** TweetFeed / @_SEAL_Org (X) — https://x.com/_SEAL_Org/status/2122798547468730503
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1447 — Microsoft Teams

```text
http://microsot-team.com
```

- **Domain:** `microsot-team.com`
- **Technique:** Typosquat (dropped 'f', singular 'team') in Teams impersonation cluster
- **Detection:** Enumerate singular/plural variants of each 'microsoft-team(s)' squat when one is found
- **Source:** TweetFeed / @_SEAL_Org (X) — https://x.com/_SEAL_Org/status/2122798547468730503
- **Status:** active
- **First seen:** 2026-11-17

### mfs-1448 — Microsoft Teams

```text
http://msteams.pro
```

- **Domain:** `msteams.pro`
- **Technique:** Brand-abbreviation squat ('msteams') on .pro used for Teams sign-in/meeting lures
- **Detection:** Block 'msteams*' labels on all TLDs except microsoft.com-owned; sandbox-confirmed by ANY.RUN
- **Source:** ANY.RUN (@anyrun_app via TweetFeed) — https://x.com/anyrun_app/status/2122344367528493434
- **Status:** active
- **First seen:** 2026-11-16

### mfs-1449 — Microsoft Outlook

```text
https://team-outlook.com
```

- **Domain:** `team-outlook.com`
- **Technique:** Typosquat lookalike domain hosting fake Outlook/Microsoft sign-in form
- **Detection:** Alert on newly registered domains containing 'outlook' outside microsoft.com/live.com; flag first-seen HTTP to apex in proxy logs
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-05

### mfs-1450 — Microsoft 365

```text
https://sidelight-microsoft.com
```

- **Domain:** `sidelight-microsoft.com`
- **Technique:** Brand-suffix typosquat ('<word>-microsoft.com') used for credential-harvest landing page
- **Detection:** Regex hunt DNS/proxy for `^[a-z]+-microsoft\.(com|net|org)$` with domain age < 30 days
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-05

### mfs-1451 — Microsoft Outlook

```text
https://secure-help-outlook.com
```

- **Domain:** `secure-help-outlook.com`
- **Technique:** Support/'secure help' themed typosquat for Outlook credential phishing
- **Detection:** Hunt URLs combining 'secure'/'help' tokens with 'outlook' and no Microsoft ASN/CDN hosting
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-05

### mfs-1452 — Microsoft Outlook

```text
https://outlookpros.com
```

- **Domain:** `outlookpros.com`
- **Technique:** Typosquat domain serving spoofed Outlook Web Access login
- **Detection:** Correlate NRD feed hits on 'outlook*' with first-time outbound POST to non-Microsoft host
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-05

### mfs-1453 — Microsoft Outlook

```text
https://outlook-help.org
```

- **Domain:** `outlook-help.org`
- **Technique:** Fake Outlook helpdesk domain hosting credential capture page
- **Detection:** Block/monitor .org registrations containing 'outlook'; Microsoft never uses outlook-*.org
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-05

### mfs-1454 — Microsoft OneDrive

```text
https://onedrivelive.live
```

- **Domain:** `onedrivelive.live`
- **Technique:** OneDrive brand-concat typosquat on .live TLD, fake document-share sign-in
- **Detection:** Alert on 'onedrive' strings in hostnames whose registrable domain is not live.com/sharepoint.com
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-05

### mfs-1455 — Microsoft OneDrive / 365

```text
https://onedrive365live.com
```

- **Domain:** `onedrive365live.com`
- **Technique:** Brand-mashup typosquat (onedrive + 365 + live) for shared-file credential lure
- **Detection:** Hunt hostnames containing two or more Microsoft brand tokens (onedrive/365/live/office)
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-05

### mfs-1456 — Microsoft Office 365

```text
https://office365professionals.com
```

- **Domain:** `office365professionals.com`
- **Technique:** Office 365 themed typosquat hosting fake tenant sign-in
- **Detection:** Query proxy logs for 'office365' in hostname where cert issuer is a free CA and domain age < 14 days
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-05

### mfs-1457 — Microsoft 365

```text
https://norply-microsoft.com
```

- **Domain:** `norply-microsoft.com`
- **Technique:** 'noreply' misspelling typosquat mimicking Microsoft notification sender for credential phishing
- **Detection:** Flag hostnames with misspelled service words (norply/noreply/no-replay) plus 'microsoft'
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-05

### mfs-1458 — Microsoft 365

```text
https://non-microsoftcloudservice.com
```

- **Domain:** `non-microsoftcloudservice.com`
- **Technique:** Pseudo-legitimate 'cloud service' lookalike used as credential-harvest landing
- **Detection:** Hunt for 'microsoftcloud'/'cloudservice' substrings on non-Microsoft ASNs
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-05

### mfs-1459 — Microsoft 365

```text
https://microsoft-turd.com
```

- **Domain:** `microsoft-turd.com`
- **Technique:** Hyphenated Microsoft brand-abuse domain in newly registered phishing cluster
- **Detection:** NRD monitoring for any registration containing 'microsoft' not owned by Microsoft Corp per WHOIS
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-05

### mfs-1460 — Microsoft 365 / Exchange Online

```text
https://mails-microsoft.com
```

- **Domain:** `mails-microsoft.com`
- **Technique:** Mail-themed Microsoft typosquat for Exchange Online credential phishing
- **Detection:** Alert on 'mail'/'mails'/'webmail' + 'microsoft' hostnames resolving outside Microsoft netblocks
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-05

### mfs-1461 — Microsoft Hotmail / Live

```text
https://hotmai1.top
```

- **Domain:** `hotmai1.top`
- **Technique:** Homoglyph typosquat (l→1) on cheap .top TLD for Live/Hotmail credential capture
- **Detection:** Run homoglyph/digit-substitution permutations of hotmail/outlook/microsoft (dnstwist) against DNS logs
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-05

### mfs-1462 — Microsoft OneDrive

```text
https://onedrivememory.cloud
```

- **Domain:** `onedrivememory.cloud`
- **Technique:** Storage-themed OneDrive typosquat ('memory'/quota lure) on .cloud TLD
- **Detection:** Hunt 'onedrive' hostnames on .cloud/.site/.online TLDs; correlate with 'storage full' email subjects
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1463 — Microsoft Word / 365

```text
https://microsoftword.cloud
```

- **Domain:** `microsoftword.cloud`
- **Technique:** Document-viewer lure typosquat prompting Microsoft sign-in to 'open' a Word file
- **Detection:** Flag hostnames combining an Office app name (word/excel/ppt) with a generic TLD
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1464 — Microsoft 365

```text
https://microsoftsecured.com
```

- **Domain:** `microsoftsecured.com`
- **Technique:** Security-themed brand typosquat hosting fake account-verification sign-in
- **Detection:** Hunt 'microsoft' + security words (secured/securitycentre/protection) in newly registered domains
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1465 — Microsoft 365

```text
https://microsoftmeshpack.com
```

- **Domain:** `microsoftmeshpack.com`
- **Technique:** Product-name lookalike domain in newly registered Microsoft phishing cluster
- **Detection:** WHOIS-diff any 'microsoft*' registration against Microsoft's registrar (MarkMonitor/CSC)
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1466 — Microsoft 365

```text
https://microsoftaccesshosting.com
```

- **Domain:** `microsoftaccesshosting.com`
- **Technique:** 'Access/hosting' themed Microsoft typosquat used for credential-harvest portal
- **Detection:** Pair with its sibling typo domain below — registration pairs are a strong phishing signal
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1467 — Microsoft 365

```text
https://microsoftaccesshosing.com
```

- **Domain:** `microsoftaccesshosing.com`
- **Technique:** Deliberate-typo sibling of microsoftaccesshosting.com (bitsquat/fat-finger registration)
- **Detection:** Hunt for near-identical domain pairs (edit distance 1-2) registered same day on same NS
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1468 — Microsoft Hotmail / Live

```text
https://hotmailsignaz.com
```

- **Domain:** `hotmailsignaz.com`
- **Technique:** Hotmail sign-in themed typosquat for Live credential harvesting
- **Detection:** Alert on 'hotmail' + 'sign'/'login' tokens in hostname; legitimate Hotmail sign-in is login.live.com only
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1469 — Microsoft Hotmail / Live

```text
https://hotmailconnect.com
```

- **Domain:** `hotmailconnect.com`
- **Technique:** Hotmail brand typosquat hosting fake Live sign-in page
- **Detection:** Block NRDs containing 'hotmail'; no legitimate Microsoft service uses a hotmail-* apex
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1470 — Microsoft Hotmail / Live

```text
https://ho7mail.icu
```

- **Domain:** `ho7mail.icu`
- **Technique:** Digit-substitution homoglyph typosquat (t→7) on .icu TLD
- **Detection:** dnstwist/urlcrazy permutations of 'hotmail' plus blanket .icu/.top/.cfd TLD scrutiny
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1471 — Microsoft Bookings / 365

```text
https://booking-microsoft.com
```

- **Domain:** `booking-microsoft.com`
- **Technique:** Microsoft Bookings themed lure domain prompting 365 sign-in to view an appointment
- **Detection:** Hunt 'booking*'+'microsoft' hostnames; real Bookings runs under outlook.office.com
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1472 — Microsoft Azure / Entra ID

```text
https://azure-microsoft.com
```

- **Domain:** `azure-microsoft.com`
- **Technique:** Azure/Entra portal lookalike typosquat for admin credential theft
- **Detection:** High-priority alert on 'azure'+'microsoft' non-Microsoft domains hit by privileged accounts
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1473 — Microsoft 365

```text
https://sec-microsoft.com
```

- **Domain:** `sec-microsoft.com`
- **Technique:** Security-alert themed Microsoft typosquat landing page
- **Detection:** Monitor short-prefix patterns (sec-, ms-, auth-) prepended to 'microsoft'
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1474 — Microsoft Outlook

```text
https://outlookguvenliktr.com
```

- **Domain:** `outlookguvenliktr.com`
- **Technique:** Turkish-language ('güvenlik' = security) regional Outlook credential-phishing typosquat
- **Detection:** Hunt localized security words (guvenlik/seguranca/securite/sicherheit) beside Microsoft brands
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1475 — Microsoft Outlook

```text
https://outlookcare.org
```

- **Domain:** `outlookcare.org`
- **Technique:** Fake Outlook support/'care' domain hosting sign-in form
- **Detection:** Flag support-themed tokens (care/help/desk/assist) combined with Microsoft brand names
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1476 — Microsoft 365

```text
https://microsoftusa.com
```

- **Domain:** `microsoftusa.com`
- **Technique:** Geo-suffix brand typosquat ('microsoft'+country) for credential harvesting
- **Detection:** Hunt 'microsoft'+country/region codes (usa/uk/india/gy) in newly registered domains
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1477 — Microsoft 365 / Defender

```text
https://microsoft-securitycentre.com
```

- **Domain:** `microsoft-securitycentre.com`
- **Technique:** Fake Microsoft Security Centre alert page harvesting tenant credentials
- **Detection:** Alert on 'securitycentre'/'security-center' + 'microsoft'; real portal is security.microsoft.com
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1478 — Microsoft Teams

```text
https://micr0s0ftteam1xol.com
```

- **Domain:** `micr0s0ftteam1xol.com`
- **Technique:** Multi-homoglyph Teams typosquat (o→0, l→1) hosting fake Teams meeting/sign-in page
- **Detection:** Detect leetspeak digit substitutions in brand tokens; combine with Teams meeting-invite email lures
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1479 — Microsoft 365 / Entra ID

```text
https://login-microsoft.cloud
```

- **Domain:** `login-microsoft.cloud`
- **Technique:** Direct login-portal impersonation ('login-microsoft') on .cloud TLD, likely AiTM proxy
- **Detection:** Critical alert: any hostname beginning 'login-microsoft'/'login.microsoft' not under microsoftonline.com
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1480 — Microsoft Hotmail / Live

```text
https://hotmaills.com
```

- **Domain:** `hotmaills.com`
- **Technique:** Character-insertion typosquat of hotmail.com for Live credential capture
- **Detection:** Levenshtein distance <=2 matching against hotmail.com/outlook.com in DNS logs
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1481 — Microsoft OneDrive

```text
https://enstar-onedrive.com
```

- **Domain:** `enstar-onedrive.com`
- **Technique:** Target-organization-prefixed OneDrive lookalike (victim-tailored spearphishing)
- **Detection:** Hunt '<yourcompanyname>-onedrive' / '-microsoft' / '-outlook' registrations continuously; highest-risk pattern
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1482 — Microsoft 365

```text
https://download-now-microsoft.com
```

- **Domain:** `download-now-microsoft.com`
- **Technique:** Download/attachment lure domain gating a fake Microsoft sign-in before 'file download'
- **Detection:** Flag 'download'/'now' action words combined with 'microsoft' in URL host
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1483 — Microsoft 365

```text
https://cases-microsoft.com
```

- **Domain:** `cases-microsoft.com`
- **Technique:** Support-case themed Microsoft typosquat for credential phishing
- **Detection:** Monitor ticket/case/claim words paired with Microsoft brand in NRD feeds
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1484 — Microsoft 365

```text
https://api-cdp-microsoft.win
```

- **Domain:** `api-cdp-microsoft.win`
- **Technique:** Fake API/CDN-style Microsoft subdomain-in-hostname typosquat on .win TLD
- **Detection:** Alert on infrastructure-sounding prefixes (api-, cdn-, aadcdn-) plus 'microsoft' on non-Microsoft TLDs
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1485 — Microsoft 365

```text
https://account-microsoftprotection.com
```

- **Domain:** `account-microsoftprotection.com`
- **Technique:** Account-protection alert lure domain harvesting Microsoft account credentials
- **Detection:** Hunt 'account'+'protection'+'microsoft' token combos; correlate with 'unusual sign-in activity' emails
- **Source:** phishunt.io (newly registered Microsoft lookalikes) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-03

### mfs-1486 — Microsoft 365

```text
https://ids1yqvhzc.sharedmsform.com
```

- **Domain:** `ids1yqvhzc.sharedmsform.com`
- **Technique:** Device-code phishing — branded SharePoint/OneDrive lure page displays a code for microsoft.com/devicelogin
- **Detection:** Alert on Entra ID deviceCode grants via Microsoft Authentication Broker client 29d9ed98-a469-4536-ade2-f981bc1d605e
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1487 — Microsoft 365

```text
https://sharedmsform.com
```

- **Domain:** `sharedmsform.com`
- **Technique:** Device-code phishing kit root domain (MadApe), 'ms form' lure naming
- **Detection:** Hunt proxy logs for root domains containing 'msform'/'sharedms' with random 10-char subdomains
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1488 — Microsoft 365

```text
https://securelogin.qimmxn.icu
```

- **Domain:** `securelogin.qimmxn.icu`
- **Technique:** MadApe redirect target hosting the device-code sign-in clone
- **Detection:** Block .icu hosts with 'securelogin'/'login' labels; flag first-seen domains under 7 days old
- **Source:** Group-IB (MadApe kit) via domaintwistex tracking — https://github.com/osintowl/domaintwistex/issues/12
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1489 — Microsoft 365

```text
https://itencrypted.co/816c04559c
```

- **Domain:** `itencrypted.co`
- **Technique:** MadApe hex-path landing URL — PDF 'encrypted document' lure to device-code flow
- **Detection:** Flag GETs to /[0-9a-f]{10} hex paths on newly registered .co domains
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1490 — Microsoft 365

```text
https://durakdisplay.com/7664453fe5
```

- **Domain:** `durakdisplay.com`
- **Technique:** MadApe hex-path landing URL on compromised/staged business domain
- **Detection:** Same 10-hex-char URI pattern across unrelated domains = single kit; pivot on URI regex
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1491 — Microsoft 365

```text
https://lvborses.com/f948e90ab1
```

- **Domain:** `lvborses.com`
- **Technique:** MadApe hex-path landing URL
- **Detection:** Correlate 10-hex URI hits with subsequent login.microsoftonline.com devicecode traffic
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1492 — Microsoft 365

```text
https://nxinet.com/d9f90ed790
```

- **Domain:** `nxinet.com`
- **Technique:** MadApe hex-path landing URL
- **Detection:** Block the hex-path regex at the proxy rather than chasing individual domains
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1493 — Microsoft 365

```text
https://inpersonevents.lvborses.com
```

- **Domain:** `inpersonevents.lvborses.com`
- **Technique:** Device-code phishing with fake event-registration lure subdomain
- **Detection:** Hunt for 'inpersonevents'/'accesscode' subdomain labels on non-corporate domains
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1494 — Microsoft 365

```text
https://accesscode.innovizeltd.com
```

- **Domain:** `accesscode.innovizeltd.com`
- **Technique:** Device-code phishing — 'accesscode' subdomain serves the code the victim pastes into Microsoft
- **Detection:** Any external page containing a 9-character alphanumeric 'access code' plus microsoft.com/devicelogin link
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1495 — Microsoft 365

```text
https://innovizeltd.com
```

- **Domain:** `innovizeltd.com`
- **Technique:** MadApe root domain staging device-code phishing subdomains
- **Detection:** Monitor passive DNS for new subdomains on these roots; kit stages before deployment
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1496 — Microsoft 365

```text
https://cgi-oi.liveoakfarmsllc.net
```

- **Domain:** `cgi-oi.liveoakfarmsllc.net`
- **Technique:** Device-code phishing subdomain (MadApe)
- **Detection:** Flag 'cgi-'/'secure-docs' labels on small-business .net domains
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1497 — Microsoft 365 / SharePoint

```text
https://secure-docs.liveoakfarmsllc.net
```

- **Domain:** `secure-docs.liveoakfarmsllc.net`
- **Technique:** Fake 'secure document' SharePoint page leading to device-code authorization
- **Detection:** Alert on 'secure-docs'/'secure-file' subdomains not on your SharePoint allowlist
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1498 — Microsoft 365

```text
https://liveoakfarmsllc.net
```

- **Domain:** `liveoakfarmsllc.net`
- **Technique:** MadApe root domain hosting multiple phishing subdomains
- **Detection:** Pivot on registrar/NS overlap across MadApe roots to pre-block staged infrastructure
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1499 — Microsoft 365 (DocuSign lure)

```text
https://docusign.cepoffices.com
```

- **Domain:** `docusign.cepoffices.com`
- **Technique:** DocuSign-branded lure page chaining into Microsoft device-code sign-in
- **Detection:** Block 'docusign.*' subdomains on domains not owned by DocuSign Inc.
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1500 — Microsoft 365

```text
https://cepoffices.co
```

- **Domain:** `cepoffices.co`
- **Technique:** MadApe root domain, 'offices' typosquat theme
- **Detection:** Hunt newly registered domains containing 'office'/'offices' on .co/.cfd/.online TLDs
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1501 — Microsoft 365 / OneDrive

```text
https://secure-file.centralhabitatge.com
```

- **Domain:** `secure-file.centralhabitatge.com`
- **Technique:** Fake OneDrive 'secure file' share into device-code flow
- **Detection:** Alert on OneDrive-themed pages hosted off *.sharepoint.com / *.onedrive.live.com
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1502 — Microsoft 365

```text
https://centralhabitatge.com
```

- **Domain:** `centralhabitatge.com`
- **Technique:** MadApe root domain
- **Detection:** Block root and wildcard subdomains; kit rotates random subdomain labels
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1503 — Microsoft 365 / OneDrive

```text
https://secure-file-portal.com
```

- **Domain:** `secure-file-portal.com`
- **Technique:** Generic 'secure file portal' lure fronting Microsoft device-code authorization
- **Detection:** Deny-list generic 'secure-file'/'secure-portal' domains at the egress proxy
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1504 — Microsoft 365 / OneDrive

```text
https://encryptedfolder.com
```

- **Domain:** `encryptedfolder.com`
- **Technique:** 'Encrypted folder' lure page to Microsoft device-code sign-in
- **Detection:** Flag 'encrypted'-themed domains in URL telemetry preceding deviceCode sign-ins
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1505 — Microsoft 365 / Outlook

```text
https://securemailencryptit.com
```

- **Domain:** `securemailencryptit.com`
- **Technique:** Fake 'secure encrypted email' (Purview/OME style) lure into device-code phishing
- **Detection:** Compare against your real OME/Purview portal URLs; anything else is phishing
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1506 — Microsoft 365

```text
https://pdfxcloud.com
```

- **Domain:** `pdfxcloud.com`
- **Technique:** PDF-attachment lure host (MadApe) redirecting to device-code page
- **Detection:** Detonate PDF attachments and extract outbound links; MadApe PDFs have known SHA1s
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1507 — Microsoft 365

```text
https://ankportal.com
```

- **Domain:** `ankportal.com`
- **Technique:** 'Portal' themed MadApe landing domain
- **Detection:** Alert on new domains ending in 'portal' resolving to the kit's hosting ASNs
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1508 — Microsoft 365

```text
https://itencrypted.co
```

- **Domain:** `itencrypted.co`
- **Technique:** MadApe root domain, IT-helpdesk theme
- **Detection:** Block the root; kit serves hex-path URIs beneath it
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1509 — Microsoft 365

```text
https://thenextplanet.cfd
```

- **Domain:** `thenextplanet.cfd`
- **Technique:** Device-code phishing on low-reputation .cfd TLD
- **Detection:** Baseline-block .cfd/.sbs/.icu TLDs outright for corporate browsing
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1510 — Microsoft 365

```text
https://immersive.cfd
```

- **Domain:** `immersive.cfd`
- **Technique:** Device-code phishing on .cfd TLD (MadApe)
- **Detection:** Low-reputation TLD block plus newly-registered-domain category enforcement
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1511 — Microsoft 365

```text
https://planer7.online
```

- **Domain:** `planer7.online`
- **Technique:** MadApe root domain on .online TLD
- **Detection:** Hunt .online domains first-seen <14 days with Microsoft-branded page titles
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1512 — Microsoft 365

```text
https://sessivesnet.us
```

- **Domain:** `sessivesnet.us`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; monitor passive DNS for newly added subdomains
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1513 — Microsoft 365

```text
https://boltonmassachusetts.us
```

- **Domain:** `boltonmassachusetts.us`
- **Technique:** MadApe root domain masquerading as a US locality site
- **Detection:** Flag .us geo-named domains hosting authentication-themed pages
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1514 — Microsoft 365

```text
https://uggsbootsoutletonlines.us
```

- **Domain:** `uggsbootsoutletonlines.us`
- **Technique:** Repurposed spam domain now serving MadApe device-code pages
- **Detection:** Old spam/counterfeit domains with new TLS certs are common kit hosts — check cert issuance date
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1515 — Microsoft 365

```text
https://powerlivings.com
```

- **Domain:** `powerlivings.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root and wildcard; correlate hits with Entra deviceCode sign-ins within 10 minutes
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1516 — Microsoft 365

```text
https://pilschip.com
```

- **Domain:** `pilschip.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Proxy-block; pivot on shared TLS cert SANs to find sibling domains
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1517 — Microsoft 365

```text
https://cmfbadminton.com
```

- **Domain:** `cmfbadminton.com`
- **Technique:** MadApe root domain (compromised/staged hobby site)
- **Detection:** Unrelated-topic domains serving Microsoft login HTML = kit deployment; check page title vs domain theme
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1518 — Microsoft 365

```text
https://adastraerrans.com
```

- **Domain:** `adastraerrans.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; hunt for MadApe YARA matches on retrieved page bodies
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1519 — Microsoft 365

```text
https://jona-construction.com
```

- **Domain:** `jona-construction.com`
- **Technique:** MadApe root domain using construction/bid-invite lure theme
- **Detection:** Bid-invitation emails linking off-brand domains are a recurring device-code lure
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1520 — Microsoft 365

```text
https://alliadesigns.co
```

- **Domain:** `alliadesigns.co`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; .co domains with design/agency names are heavily reused by this kit
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1521 — Microsoft 365

```text
https://healthy39.co
```

- **Domain:** `healthy39.co`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Proxy-block; correlate with PDF attachment detonation links
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1522 — Microsoft 365

```text
https://szwhtl.com
```

- **Domain:** `szwhtl.com`
- **Technique:** MadApe root domain (random-consonant naming)
- **Detection:** Hunt 5-7 char consonant-only .com domains hosting login pages
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1523 — Microsoft 365

```text
https://antaiyimin.com
```

- **Domain:** `antaiyimin.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; pivot on hosting ASN shared with other MadApe roots
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1524 — Microsoft 365

```text
https://durakdisplay.com
```

- **Domain:** `durakdisplay.com`
- **Technique:** MadApe root domain serving hex-path device-code pages
- **Detection:** Block root plus the /[0-9a-f]{10} URI regex
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1525 — Microsoft 365

```text
https://kecifang.com
```

- **Domain:** `kecifang.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; monitor for new subdomain creation in passive DNS
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1526 — Microsoft 365

```text
https://travestiilan.com
```

- **Domain:** `travestiilan.com`
- **Technique:** Repurposed adult-spam domain now hosting MadApe pages
- **Detection:** Category-mismatch alerting: 'adult' categorized domain returning Microsoft login HTML
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1527 — Microsoft 365

```text
https://uouso.net
```

- **Domain:** `uouso.net`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; short nonsense .net domains are typical kit hosts
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1528 — Microsoft 365

```text
https://liva-fit.com
```

- **Domain:** `liva-fit.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; correlate click telemetry with Entra deviceCode success events
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1529 — Microsoft 365

```text
https://haoekang.com
```

- **Domain:** `haoekang.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; hunt sibling domains via shared Let's Encrypt cert issuance batches
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1530 — Microsoft 365

```text
https://nngresearch.net
```

- **Domain:** `nngresearch.net`
- **Technique:** MadApe root domain with research/consultancy lure theme
- **Detection:** Block root; 'research'/'report' themed domains used in survey-style lures
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1531 — Microsoft 365

```text
https://albairaqllc.com
```

- **Domain:** `albairaqllc.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; LLC-named shell domains are frequent kit hosts
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1532 — Microsoft 365

```text
https://nsboards.com
```

- **Domain:** `nsboards.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; watch for board/committee document-share lures
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1533 — Microsoft 365

```text
https://lvborses.com
```

- **Domain:** `lvborses.com`
- **Technique:** MadApe root domain with event-registration subdomains
- **Detection:** Block root and wildcard subdomains
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1534 — Microsoft 365

```text
https://opticaberl.com
```

- **Domain:** `opticaberl.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; pivot on WHOIS registrar + creation-date clustering
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1535 — Microsoft 365

```text
https://tardgvhse.com
```

- **Domain:** `tardgvhse.com`
- **Technique:** MadApe root domain (DGA-like random string)
- **Detection:** Flag high-entropy pronounceability-failing .com domains serving login pages
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1536 — Microsoft 365

```text
https://nctravelme.net
```

- **Domain:** `nctravelme.net`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; travel-themed domains used for itinerary/booking lures
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1537 — Microsoft 365

```text
https://nxinet.com
```

- **Domain:** `nxinet.com`
- **Technique:** MadApe root domain serving hex-path device-code pages
- **Detection:** Block root plus hex-path URI regex
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1538 — Microsoft 365

```text
https://ircjunx.com
```

- **Domain:** `ircjunx.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; pivot on shared JS asset hashes across kit hosts
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1539 — Microsoft 365

```text
https://sucosos.com
```

- **Domain:** `sucosos.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; run Group-IB MadApe YARA against fetched page bodies
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1540 — Microsoft 365

```text
https://schunk-usa.com
```

- **Domain:** `schunk-usa.com`
- **Technique:** Brand-impersonating MadApe root domain (industrial supplier lookalike)
- **Detection:** Monitor for lookalikes of your suppliers' domains — vendor-impersonation is the common MadApe lure
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1541 — Microsoft 365

```text
https://magna-ss.com
```

- **Domain:** `magna-ss.com`
- **Technique:** Supplier-lookalike MadApe root domain
- **Detection:** Hyphenated variants of real supplier names are a strong phishing signal in mail logs
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1542 — Microsoft 365

```text
https://mahogany-records.com
```

- **Domain:** `mahogany-records.com`
- **Technique:** MadApe root domain with 'records' document lure theme
- **Detection:** Block root; 'records'/'files'/'docs' themed domains in inbound links
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1543 — Microsoft 365

```text
https://patousducourtaou.com
```

- **Domain:** `patousducourtaou.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; compromised small-business WordPress hosts serve the kit in subdirectories
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1544 — Microsoft 365

```text
https://unitedkrew.com
```

- **Domain:** `unitedkrew.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; pivot on NS records shared with other listed roots
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1545 — Microsoft 365

```text
https://zakosta.info
```

- **Domain:** `zakosta.info`
- **Technique:** MadApe device-code phishing root domain on .info
- **Detection:** Treat .info authentication pages as hostile by default
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1546 — Microsoft 365

```text
https://afkarperfumes.com
```

- **Domain:** `afkarperfumes.com`
- **Technique:** Repurposed retail domain hosting MadApe pages
- **Detection:** Shopping-categorized domain returning a Microsoft sign-in page = category mismatch alert
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1547 — Microsoft 365

```text
https://wbconnecticut.net
```

- **Domain:** `wbconnecticut.net`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; US-geo-named domains used for regional-business lures
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1548 — Microsoft 365

```text
https://cncsinks.com
```

- **Domain:** `cncsinks.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; manufacturing-named domains pair with RFQ/bid lures
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1549 — Microsoft 365

```text
https://zhifabiao.com
```

- **Domain:** `zhifabiao.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; pivot on hosting IP to uncover co-hosted kit domains
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1550 — Microsoft 365

```text
https://szfeisi.com
```

- **Domain:** `szfeisi.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; 'sz' prefixed throwaway domains recur across this kit
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1551 — Microsoft 365

```text
https://faxtronics.com
```

- **Domain:** `faxtronics.com`
- **Technique:** MadApe root domain with fax/voicemail notification lure theme
- **Detection:** Fake fax/voicemail notifications linking external domains then requesting a code
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1552 — Microsoft 365

```text
https://coserflwang.com
```

- **Domain:** `coserflwang.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; high-entropy name + login page is the kit's fingerprint
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1553 — Microsoft 365

```text
https://inetcities.net
```

- **Domain:** `inetcities.net`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root and wildcard subdomains
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1554 — Microsoft 365

```text
https://theaxisrpo.com
```

- **Domain:** `theaxisrpo.com`
- **Technique:** MadApe root domain with recruiting/HR lure theme
- **Detection:** HR/offer-letter lures requesting a sign-in code are device-code phishing
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1555 — Microsoft 365

```text
https://zbxyom.com
```

- **Domain:** `zbxyom.com`
- **Technique:** MadApe device-code phishing root domain (random string)
- **Detection:** Block root; flag 6-char random .com domains with valid TLS and login HTML
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1556 — Microsoft 365

```text
https://cfhlsmgs.com
```

- **Domain:** `cfhlsmgs.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; consonant-cluster domains cluster in this kit's infrastructure
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1557 — Microsoft 365

```text
https://protectionwire.com
```

- **Domain:** `protectionwire.com`
- **Technique:** MadApe root domain with security-notification lure theme
- **Detection:** 'Protection'/'security' named external domains in Microsoft-branded alerts
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1558 — Microsoft 365

```text
https://media2memories.com
```

- **Domain:** `media2memories.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block root; pivot on co-hosted domains at the same IP
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1559 — Microsoft 365

```text
https://spindleberryinns.co.uk
```

- **Domain:** `spindleberryinns.co.uk`
- **Technique:** Compromised UK hospitality site hosting MadApe device-code pages
- **Detection:** Block host; .co.uk SMB sites are frequently compromised for this kit
- **Source:** Group-IB (MadApe kit) — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1560 — Microsoft SharePoint Online

```text
https://support.microsoftonline-sharepoint.online
```

- **Domain:** `support.microsoftonline-sharepoint.online`
- **Technique:** Lookalike subdomain on microsoftonline-sharepoint.online hosting a fake SharePoint/M365 sign-in
- **Detection:** Alert on any resolved hostname containing 'microsoftonline-' that is not under microsoftonline.com
- **Source:** phishunt (urlscan/OpenPhish feed) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-12-07

### mfs-1561 — Microsoft 365 / Entra ID

```text
https://tap.microsoftonline-auth.com
```

- **Domain:** `tap.microsoftonline-auth.com`
- **Technique:** Typosquat auth domain serving a cloned login.microsoftonline.com sign-in form
- **Detection:** Proxy-block *.microsoftonline-auth.com; hunt DNS for 'microsoftonline-auth'
- **Source:** phishunt (urlscan/OpenPhish feed) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-12-07

### mfs-1562 — Microsoft

```text
https://microsoftupgrade.tech
```

- **Domain:** `microsoftupgrade.tech`
- **Technique:** Newly registered typosquat for 'upgrade your Microsoft account' credential lure
- **Detection:** Flag newly-registered domains matching ^microsoft.*\.(tech|top|digital)$ in first 72h
- **Source:** phishunt new registrations — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1563 — Microsoft 365 / Outlook

```text
https://microsoft365mailreply.digital
```

- **Domain:** `microsoft365mailreply.digital`
- **Technique:** Newly registered mail-themed typosquat ('mail reply') for M365 credential harvesting
- **Detection:** Hunt for 'microsoft365' + mail/reply keyword combos in newly observed domains
- **Source:** phishunt new registrations — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1564 — Microsoft

```text
https://microsoft-vn.com
```

- **Domain:** `microsoft-vn.com`
- **Technique:** Newly registered geo-branded typosquat (Vietnam) for regional sign-in lure
- **Detection:** Alert on 'microsoft-<cc>' two-letter country-code lookalikes
- **Source:** phishunt new registrations — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1565 — Microsoft Edge / Microsoft account

```text
https://microsoft-edge.top
```

- **Domain:** `microsoft-edge.top`
- **Technique:** Newly registered product-name typosquat on .top TLD
- **Detection:** Block .top/.xyz/.icu newly-registered domains containing 'microsoft'
- **Source:** phishunt new registrations — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1566 — Microsoft Hotmail / Outlook.com

```text
https://hotmails.tech
```

- **Domain:** `hotmails.tech`
- **Technique:** Pluralized brand typosquat ('hotmails') for webmail credential phishing
- **Detection:** Regex ^hotmails?\. across new-domain feeds; block all three sibling TLDs together
- **Source:** phishunt new registrations — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1567 — Microsoft Hotmail / Outlook.com

```text
https://hotmails.space
```

- **Domain:** `hotmails.space`
- **Technique:** Pluralized brand typosquat registered in same bulk batch as hotmails.tech/.online
- **Detection:** Pivot on registrant/NS of hotmails.* cluster to find siblings
- **Source:** phishunt new registrations — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1568 — Microsoft Hotmail / Outlook.com

```text
https://hotmails.online
```

- **Domain:** `hotmails.online`
- **Technique:** Pluralized brand typosquat, bulk-registered webmail phishing infrastructure
- **Detection:** Bulk registrations seconds apart sharing NS = cluster indicator
- **Source:** phishunt new registrations — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1569 — Microsoft account

```text
https://micr0s0ft.xyz
```

- **Domain:** `micr0s0ft.xyz`
- **Technique:** Homoglyph typosquat (o→0 twice) for fake Microsoft sign-in
- **Detection:** Run digit-for-letter homoglyph expansion of 'microsoft' against DNS logs
- **Source:** phishunt new registrations — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-07

### mfs-1570 — Microsoft Outlook

```text
https://outlooksucks.xyz
```

- **Domain:** `outlooksucks.xyz`
- **Technique:** Brand-containing newly registered domain used as Outlook sign-in lure host
- **Detection:** Match 'outlook' substring in newly-observed .xyz registrations
- **Source:** phishunt new registrations — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-06

### mfs-1571 — Microsoft Outlook

```text
https://outlookaim.net
```

- **Domain:** `outlookaim.net`
- **Technique:** Outlook-branded typosquat for webmail credential capture
- **Detection:** Alert on non-Microsoft registrant domains beginning with 'outlook'
- **Source:** phishunt new registrations — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-06

### mfs-1572 — Microsoft

```text
https://microsoftcum.com
```

- **Domain:** `microsoftcum.com`
- **Technique:** Newly registered brand-abuse domain in Microsoft phishing cluster
- **Detection:** Block newly-registered .com containing 'microsoft' with no MS registrant
- **Source:** phishunt new registrations — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-06

### mfs-1573 — Microsoft Hotmail

```text
https://hotmailstore.com
```

- **Domain:** `hotmailstore.com`
- **Technique:** Brand+generic-noun typosquat for Hotmail/Outlook.com credential phishing
- **Detection:** Hunt 'hotmail'+noun compounds (store, connect, signaz) across new domains
- **Source:** phishunt new registrations — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-06

### mfs-1574 — Microsoft 365

```text
https://centric-microsoftpractice.com
```

- **Domain:** `centric-microsoftpractice.com`
- **Technique:** Victim-org-prefixed brand domain (tenant-targeted spear-phishing pattern)
- **Detection:** Alert on '<yourcompany>-microsoft*' or 'microsoft-<yourcompany>' registrations
- **Source:** phishunt new registrations — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-06

### mfs-1575 — Microsoft 365

```text
https://beasleyallen-microsoft.com
```

- **Domain:** `beasleyallen-microsoft.com`
- **Technique:** Org-name + Microsoft combo domain for targeted tenant credential phishing
- **Detection:** Monitor CT logs for certs pairing your brand with 'microsoft'
- **Source:** phishunt new registrations — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-06

### mfs-1576 — Microsoft 365 / Entra ID

```text
https://microsoft-login.online
```

- **Domain:** `microsoft-login.online`
- **Technique:** Direct 'microsoft-login' typosquat hosting fake sign-in
- **Detection:** Block all newly-registered 'microsoft-login.*' variants (.dev/.online/.cloud seen)
- **Source:** phishunt new registrations — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-05

### mfs-1585 — Microsoft Support / Microsoft account

```text
https://microsoft.authorised-support.com
```

- **Domain:** `microsoft.authorised-support.com`
- **Technique:** Deceptive-subdomain phishing — 'microsoft.' prefixed onto attacker apex authorised-support.com
- **Detection:** Parse eTLD+1, not the leftmost label; alert when leftmost label is a brand but apex is not
- **Source:** OpenPhish (via phishunt) — https://phishunt.io/source/openphish/
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1586 — Microsoft Defender / Exchange Online Protection

```text
https://microsoftquarantine.authorised-support.com
```

- **Domain:** `microsoftquarantine.authorised-support.com`
- **Technique:** Quarantined-message lure on attacker apex with brand as subdomain label
- **Detection:** Hunt 'quarantine' + brand subdomain labels; block *.authorised-support.com
- **Source:** OpenPhish (via phishunt) — https://phishunt.io/source/openphish/
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1587 — Microsoft 365

```text
https://support.m365-microsoft.com
```

- **Domain:** `support.m365-microsoft.com`
- **Technique:** 'm365-microsoft' hyphenated typosquat posing as M365 support portal sign-in
- **Detection:** Regex (m365|office365|o365)[-.]microsoft against DNS/proxy logs
- **Source:** OpenPhish (via phishunt) — https://phishunt.io/source/openphish/
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1588 — Microsoft 365

```text
https://reactivar-microsoft-365.iceiy.com
```

- **Domain:** `reactivar-microsoft-365.iceiy.com`
- **Technique:** Spanish 'reactivate your M365' lure on free iceiy.com hosting
- **Detection:** Block *.iceiy.com and other free PHP hosts; flag reactivar/verificar + microsoft
- **Source:** OpenPhish (via phishunt) — https://phishunt.io/source/openphish/
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1589 — Microsoft Outlook

```text
https://go.outlooksmnail.top
```

- **Domain:** `go.outlooksmnail.top`
- **Technique:** Typosquat ("outlooksmnail") hosting a fake Outlook/Microsoft webmail sign-in on a cheap .top TLD
- **Detection:** Alert on newly-observed .top/.sbs/.cfd domains whose SLD fuzzy-matches 'outlook'/'hotmail' within edit distance 2; block at DNS
- **Source:** phishunt.io (CT + OpenPhish + urlscan aggregation) — https://phishunt.io/suspicious/microsoft/
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1590 — Microsoft account / Entra ID

```text
https://accountsloginreview.blob.core.windows.net
```

- **Domain:** `accountsloginreview.blob.core.windows.net`
- **Technique:** Credential harvesting page hosted on Azure Blob Storage so the lure sits on a real microsoft-owned *.blob.core.windows.net hostname
- **Detection:** Hunt proxy/DNS for *.blob.core.windows.net and *.web.core.windows.net requests returning text/html with no corresponding tenant-approved storage account
- **Source:** PhishDestroy — https://phishdestroy.io/domain/accountsloginreview.blob.core.windows.net/
- **Status:** active
- **First seen:** 2026-12-01

### mfs-1591 — Microsoft 365

```text
https://qr9kjmfp46haur.z22.web.core.windows.net
```

- **Domain:** `qr9kjmfp46haur.z22.web.core.windows.net`
- **Technique:** Azure Static Website (random-label *.z22.web.core.windows.net) serving a Microsoft sign-in lure, commonly reached via QR code
- **Detection:** Flag HTTP GETs to random 14-char hostnames under *.z*.web.core.windows.net; these are never legitimate corporate assets
- **Source:** PhishDestroy — https://phishdestroy.io/domain/qr9kjmfp46haur.z22.web.core.windows.net/
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1592 — Microsoft 365 / Entra ID

```text
https://dr-director.com/dr/
```

- **Domain:** `dr-director.com`
- **Technique:** OAuth-redirect phishing — abuses genuine login.microsoftonline.com authorize links with prompt=none, then redirects to this attacker host to capture the auth code
- **Detection:** Alert on Entra sign-in logs where the redirect_uri or reply URL leaves *.microsoft.com, and on 30+ consecutive slashes or encoded email in the OAuth state parameter
- **Source:** Island (Threat Research) — https://www.island.io/blog/the-link-says-microsoft-the-destination-does-not
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1593 — Microsoft 365 / Entra ID

```text
https://scopeview.cc
```

- **Domain:** `scopeview.cc`
- **Technique:** Registered redirect host in the same Microsoft OAuth silent-authorization phishing chain (nested authorize hops)
- **Detection:** Block the domain and hunt for nested login.microsoftonline.com/authorize hops whose final hop is a non-Microsoft registered domain; also hunt the altered Graph hostname graphing.microsoft.com
- **Source:** Island (Threat Research) — https://www.island.io/blog/the-link-says-microsoft-the-destination-does-not
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1595 — Microsoft / Hotmail

```text
https://login-hotmaii.com
```

- **Domain:** `login-hotmaii.com`
- **Technique:** Homoglyph typosquat (hotmaii ← hotmail) rendering a dark Microsoft 'Sign in — Use your Microsoft account' card
- **Detection:** Run an i/l/rn homoglyph permutation list for hotmail/outlook/microsoft against CT log issuance and newly registered domain feeds
- **Source:** PhishDestroy — https://phishdestroy.io/domain/login-hotmaii.com/
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1599 — Microsoft Office 365

```text
https://office365login-1f9d1.web.app
```

- **Domain:** `office365login-1f9d1.web.app`
- **Technique:** Firebase Hosting (*.web.app) page showing only 'Redirecting.....' that forwards to the credential-capture stage
- **Detection:** Hunt *.web.app and *.firebaseapp.com hostnames containing 'office365'/'login'; interstitials with a body under 100 bytes and a JS redirect are high-signal
- **Source:** PhishDestroy — https://phishdestroy.io/domain/office365login-1f9d1.web.app/
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1600 — Microsoft Outlook / Live

```text
https://web3.outlook1.cc
```

- **Domain:** `web3.outlook1.cc`
- **Technique:** Typosquat credential-harvesting page on cheap .cc domain serving a cloned Outlook web sign-in form
- **Detection:** Alert on proxy/DNS requests to *.outlook1.cc and any non-Microsoft host whose page title contains 'Outlook' and posts to a non-login.microsoftonline.com endpoint
- **Source:** OpenPhish / phishunt.io — https://phishunt.io/company/microsoft/
- **Status:** active
- **First seen:** 2026-12-09

### mfs-1601 — Microsoft 365 / OneDrive

```text
https://mm-lasertechnik.lastingonlineexperiences.de
```

- **Domain:** `mm-lasertechnik.lastingonlineexperiences.de`
- **Technique:** Password-protected PDF 'Project Bid Invitation' attachment leading to a fake OneDrive document drive and a two-step (email then password) Microsoft login clone
- **Detection:** Hunt for subdomains of lastingonlineexperiences.de in web proxy logs; flag two-step credential forms where the email field is prefilled from a URL fragment
- **Source:** Cofense PDC via Threadlinqs (TL-2026-7739) — https://intel.threadlinqs.com/threat/TL-2026-7739
- **Status:** active
- **First seen:** 2026-12-09

### mfs-1602 — Microsoft 365

```text
https://nbpn.lastingonlineexperiences.de/nasa.php
```

- **Domain:** `nbpn.lastingonlineexperiences.de`
- **Technique:** Credential POST/exfiltration endpoint behind the fake Microsoft login in the bid-invitation campaign
- **Detection:** Alert on any HTTP POST to a URI path ending in /nasa.php, especially with form fields named for email/password; resolve lastingonlineexperiences.de to 67.205.150.245
- **Source:** Cofense PDC via Threadlinqs (TL-2026-7739) — https://intel.threadlinqs.com/threat/TL-2026-7739
- **Status:** active
- **First seen:** 2026-12-09

### mfs-1603 — Microsoft 365 / OneDrive

```text
https://slotpastimaxwin50jt.online/autoproject@autoproject.com/index.php
```

- **Domain:** `slotpastimaxwin50jt.online`
- **Technique:** First-hop redirector embedded in the PDF button; victim email address is carried as a URL path segment before the OneDrive/Microsoft login clone
- **Detection:** Hunt proxy logs for URLs containing an '@' and an email-address-shaped path segment immediately before index.php — a strong per-recipient phishing personalisation marker
- **Source:** Cofense PDC via Threadlinqs (TL-2026-7739) — https://intel.threadlinqs.com/threat/TL-2026-7739
- **Status:** active
- **First seen:** 2026-12-09

### mfs-1604 — Microsoft 365 / Entra ID

```text
https://storage.googleapis.com/css-auth/
```

- **Domain:** `storage.googleapis.com`
- **Technique:** Open-redirect abuse — genuine login.microsoftonline.com OAuth authorize link with prompt=none bounces to an attacker-registered reply URL hosted in a Google Cloud Storage bucket, which then loads the fake sign-in / device-code lure
- **Detection:** Flag Entra sign-in logs for consent-free authorize requests to unknown third-party client IDs whose reply URL is a storage.googleapis.com or s3 bucket; block the css-auth bucket path at the proxy
- **Source:** Island Security Research — https://www.island.io/blog/the-link-says-microsoft-the-destination-does-not
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1605 — Microsoft 365 / Entra ID

```text
https://s3.us-east-1.amazonaws.com/tan.clear.strong/
```

- **Domain:** `s3.us-east-1.amazonaws.com`
- **Technique:** S3-hosted intermediary landing page in the Microsoft OAuth redirect chain, forwarding victims to a device-code phishing lure
- **Detection:** Alert on referer chains of login.microsoftonline.com -> *.amazonaws.com -> unknown host; hunt the 212 suspect client IDs published in Island's client-ids-2026-11.csv against Entra AuditLogs
- **Source:** Island Security Research — https://www.island.io/blog/the-link-says-microsoft-the-destination-does-not
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1611 — Microsoft Account (via Adobe Acrobat decoy)

```text
https://lp.constantcontactpages.com/cu/We6jN0q
```

- **Domain:** `lp.constantcontactpages.com`
- **Technique:** Abused Constant Contact landing page as the trusted first hop in a device-code phishing chain ending at a fake Microsoft identity-verification page
- **Detection:** Treat lp.constantcontactpages.com /cu/ short links in inbound mail as suspicious when the sender is not an approved marketing partner; correlate with Entra device-code grant sign-ins minutes later
- **Source:** Cofense PDC via Threadlinqs (TL-2026-6716) — https://intel.threadlinqs.com/threat/TL-2026-6716
- **Status:** active
- **First seen:** 2026-11-23

### mfs-1612 — Microsoft 365 / SharePoint

```text
https://office.com-access-sharepoint.com
```

- **Domain:** `office.com-access-sharepoint.com`
- **Technique:** Typosquat credential-harvest page at end of a multi-stage chain (shortener → Cloudflare CAPTCHA → fake Zoom registration → replica Microsoft sign-in)
- **Detection:** Alert on any DNS/proxy resolution of hostnames where 'office.com' or 'login.microsoftonline.com' appears as a left-hand label rather than the registrable domain; treat hits as stage-4 credential compromise and force reset
- **Source:** Threadlinqs Intelligence (TL-2026-7860) — https://intel.threadlinqs.com/threat/TL-2026-7860
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1613 — Microsoft 365

```text
https://picis.net
```

- **Domain:** `picis.net`
- **Technique:** Evilginx2 AiTM reverse proxy stealing credentials, session cookies and OAuth tokens after MFA succeeds
- **Detection:** Hunt Entra sign-in logs for session cookies with ~31536000s (1-year) lifetime and the same session token reused from geographically distant ASNs
- **Source:** Lexfo via GBHackers / Rescana — https://gbhackers.com/evilginx-operators-stealing-microsoft-365/
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1614 — Microsoft 365

```text
https://vinicious.picis.net
```

- **Domain:** `vinicious.picis.net`
- **Technique:** Evilginx phishing proxy subdomain fronting the login.microsoftonline.com phishlet
- **Detection:** Flag newly observed subdomains on a parent domain that also serves a /verify-human anti-bot gate; block the whole apex at the secure web gateway
- **Source:** Lexfo via Rescana — https://www.rescana.com/post/misconfigured-server-exposes-evilginx-phishing-campaigns-bypassing-mfa-to-target-microsoft-365-accounts
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1615 — Microsoft 365

```text
https://verify.picis.net/verify-human
```

- **Domain:** `verify.picis.net`
- **Technique:** Browser-fingerprinting anti-bot gateway that filters sandboxes before handing victims to the AiTM Microsoft login proxy
- **Detection:** Proxy-log regex for URI path '/verify-human' on non-Cloudflare, newly registered domains preceding a login.microsoftonline.com-styled page
- **Source:** Lexfo via Rescana — https://www.rescana.com/post/misconfigured-server-exposes-evilginx-phishing-campaigns-bypassing-mfa-to-target-microsoft-365-accounts
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1616 — Microsoft 365

```text
https://queeenspropertyservices.ca
```

- **Domain:** `queeenspropertyservices.ca`
- **Technique:** Typosquat (tripled 'e') delivery domain redirecting to the Evilginx Microsoft 365 AiTM proxy
- **Detection:** Run character-repetition typosquat detection over inbound link domains; 'queeens' style triple-letter insertions are a strong signal
- **Source:** Lexfo via Rescana — https://www.rescana.com/post/misconfigured-server-exposes-evilginx-phishing-campaigns-bypassing-mfa-to-target-microsoft-365-accounts
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1617 — Microsoft 365

```text
https://valoufroo.in.net
```

- **Domain:** `valoufroo.in.net`
- **Technique:** Credential-capture reverse proxy (same operator cluster as picis.net) targeting Microsoft sign-in
- **Detection:** Block the *.in.net suffix family or alert on it — low legitimate enterprise usage, high phishing base rate
- **Source:** Lexfo via Rescana — https://www.rescana.com/post/misconfigured-server-exposes-evilginx-phishing-campaigns-bypassing-mfa-to-target-microsoft-365-accounts
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1618 — Microsoft 365

```text
https://2fa.valoufroo.in.net
```

- **Domain:** `2fa.valoufroo.in.net`
- **Technique:** Device Code Flow phishing (black-queen framework) presenting an attacker-generated Microsoft device code
- **Detection:** Entra: Conditional Access report-only rule on authenticationProtocol == deviceCode; alert when error 50199 is followed within 5 minutes by a successful deviceCode sign-in for the same UPN
- **Source:** Lexfo via Rescana — https://www.rescana.com/post/misconfigured-server-exposes-evilginx-phishing-campaigns-bypassing-mfa-to-target-microsoft-365-accounts
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1619 — Microsoft 365

```text
http://microsoft.o356.ee/0ekxrgqe64d9e4vz
```

- **Domain:** `microsoft.o356.ee`
- **Technique:** Homoglyph/typosquat apex ('o356' for 'o365') with 'microsoft' as a left-hand label plus random path token per victim
- **Detection:** Regex inbound URLs for apexes matching o3[0-9]{2}\. or 0ffice/o365 digit-swaps; alert when 'microsoft' appears as a subdomain label of a non-Microsoft apex
- **Source:** OpenPhish (via phishunt.io feed) — https://phishunt.io/source/openphish/
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1620 — Microsoft Outlook

```text
https://outlook-mailer.com/signin
```

- **Domain:** `outlook-mailer.com`
- **Technique:** Typosquat fake Outlook webmail sign-in; victim identity passed as a JWT in the ?t= query parameter
- **Detection:** Hunt for GET /signin?t=<base64url JWT> on non-Microsoft hosts containing 'outlook' in the registrable domain; decode the JWT to recover targeted recipients
- **Source:** OpenPhish (via phishunt.io feed) — https://phishunt.io/feed.txt
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1621 — Microsoft account

```text
https://verificarcuenta-micros0ft2026way.zya.me/?i=1
```

- **Domain:** `verificarcuenta-micros0ft2026way.zya.me`
- **Technique:** Spanish-language 'verify your account' typosquat (zero-for-o) hosted on free zya.me subdomain hosting
- **Detection:** Block free dynamic-DNS/subdomain hosts (zya.me, yzz.me, iceiy.com, mooo.com) outright; alert on 'micros0ft'/'micr0soft' digit substitutions in any URL
- **Source:** OpenPhish (via phishunt.io feed) — https://phishunt.io/source/openphish/
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1622 — Microsoft 365

```text
https://microsoft0117.vercel.app
```

- **Domain:** `microsoft0117.vercel.app`
- **Technique:** Brand-plus-digits phishing page on Vercel free app hosting (same pattern as hotmail-two.vercel.app / microsoft-alpha.vercel.app)
- **Detection:** Alert on any *.vercel.app, *.netlify.app, *.pages.dev or *.workers.dev hostname whose label contains microsoft/outlook/hotmail/office/onedrive
- **Source:** OpenPhish (via phishunt.io feed) — https://phishunt.io/source/openphish/
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1623 — Microsoft OneDrive

```text
http://creyt.cl/centennialcws/onedrive-verify-obf.html
```

- **Domain:** `creyt.cl`
- **Technique:** Obfuscated HTML credential-harvest page dropped on a compromised legitimate .cl website
- **Detection:** Proxy rule for URI paths containing 'onedrive' plus '.html' on unrelated third-party domains; the '-obf' suffix marks obfuscated-JS kit pages
- **Source:** OpenPhish (via phishunt.io feed) — https://phishunt.io/source/openphish/
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1632 — Microsoft 365

```text
https://alliadesigns.com/ceb7d18802
```

- **Domain:** `alliadesigns.com`
- **Technique:** MadApe kit — PDF lure to intermediary page that supplies a Microsoft device code, bypassing password capture entirely
- **Detection:** Proxy-log alert on POST to /api/code/entered and GET /api/code/status/* — MadApe's shared backend endpoints
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1633 — Microsoft 365

```text
https://itencrypted.com/64d32dx
```

- **Domain:** `itencrypted.com`
- **Technique:** MadApe kit — 'encrypted document' lure path leading to Microsoft device-code authorization
- **Detection:** Flag short random hex/alnum single-segment paths (6-10 chars) on Dynadot-registered domains created mid-June to late-August 2026
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1634 — Microsoft 365

```text
https://form-viva.site
```

- **Domain:** `form-viva.site`
- **Technique:** MadApe device-code phishing root domain (PhishEye 'connect-pages-<b>' / '<b>-<kw>' naming family)
- **Detection:** Hunt domains matching connect-pages-*, connect-* or <brand>-<keyword> patterns with MadApe's /api/code/ endpoints
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1635 — Microsoft 365

```text
https://yzhrope.com
```

- **Domain:** `yzhrope.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Block MadApe apexes and alert on any Entra deviceCode sign-in within 15 minutes of a DNS query for one
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1636 — Microsoft 365

```text
https://travelzens.com
```

- **Domain:** `travelzens.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** YARA/JS hunt for MadApe's shared cc() function in page source served from these hosts
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1637 — Microsoft 365

```text
https://glamourevive.com
```

- **Domain:** `glamourevive.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Detonate password-protected PDF attachments in isolation; MadApe chains require a user click before redirecting
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1638 — Microsoft 365

```text
https://lcscenter.com
```

- **Domain:** `lcscenter.com`
- **Technique:** MadApe device-code phishing root domain
- **Detection:** Enforce Conditional Access blocking device-code flow; start report-only to enumerate legitimate device-code workflows
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1639 — Microsoft 365

```text
https://planer7.com
```

- **Domain:** `planer7.com`
- **Technique:** MadApe device-code phishing root domain (.com sibling of the already-tracked planer7.online)
- **Detection:** Pivot every confirmed MadApe apex across sibling TLDs — operators register .com/.online/.cfd pairs
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1640 — Microsoft 365

```text
https://householdwares.com
```

- **Domain:** `householdwares.com`
- **Technique:** MadApe device-code phishing root domain (.com sibling of householdwares.co)
- **Detection:** Resolve and block both .co and .com registrations of MadApe second-level labels
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1641 — Microsoft 365

```text
https://healthy39.com
```

- **Domain:** `healthy39.com`
- **Technique:** MadApe device-code phishing root domain (.com sibling of healthy39.co)
- **Detection:** Alert on Dynadot-registered domains (86% of MadApe registrations) newly resolving from enterprise endpoints
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1642 — Microsoft 365

```text
https://nngresearch.com
```

- **Domain:** `nngresearch.com`
- **Technique:** MadApe device-code phishing root domain (.com sibling of nngresearch.net)
- **Detection:** Hunt proxy logs for /api/code/entered POSTs regardless of hostname — endpoint is kit-invariant
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1643 — Microsoft 365

```text
https://cepoffices.com
```

- **Domain:** `cepoffices.com`
- **Technique:** MadApe device-code phishing root domain (apex of the already-tracked docusign.cepoffices.com lure)
- **Detection:** When a phishing subdomain is found, block the apex and enumerate all siblings via passive DNS
- **Source:** Group-IB — https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/
- **Status:** active
- **First seen:** 2026-11-25

### mfs-1644 — Microsoft Teams

```text
https://microsoft-teams-web.com
```

- **Domain:** `microsoft-teams-web.com`
- **Technique:** Typosquat domain hosting a fake Microsoft Teams/Entra ID sign-in page
- **Detection:** Alert on newly-observed domains matching /microsoft[-.](web)?teams?/ in proxy/DNS logs that are not *.microsoft.com or *.teams.microsoft.com
- **Source:** phishunt.io (OpenPhish-sourced live feed) — https://phishunt.io/feed.txt
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1645 — Microsoft Teams

```text
https://microsoft-webteams.com
```

- **Domain:** `microsoft-webteams.com`
- **Technique:** Typosquat domain, sibling of microsoft-teams-web.com on the same hosting cluster
- **Detection:** Pivot on shared hosting IP/ASN of microsoft-teams-web.com to surface the full typosquat cluster
- **Source:** phishunt.io (OpenPhish-sourced live feed) — https://phishunt.io/feed.txt
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1646 — Microsoft Teams

```text
https://microsoft-teams-online.com
```

- **Domain:** `microsoft-teams-online.com`
- **Technique:** Typosquat Teams meeting-invite lure leading to credential capture
- **Detection:** Hunt email URL clicks to any hostname containing 'teams' plus 'online' that is not microsoft.com-owned
- **Source:** phishunt.io (OpenPhish-sourced live feed) — https://phishunt.io/feed.txt
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1647 — Microsoft 365

```text
https://microsoft-online.gr
```

- **Domain:** `microsoft-online.gr`
- **Technique:** ccTLD typosquat of 'microsoftonline' hosting a fake Microsoft sign-in page
- **Detection:** Flag any resolution of hostnames containing 'microsoftonline' on a TLD other than .com
- **Source:** phishunt.io (OpenPhish-sourced live feed) — https://phishunt.io/feed.txt
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1648 — Microsoft 365 / OneDrive

```text
https://site.com-microsoftonline-ondrive.ca
```

- **Domain:** `site.com-microsoftonline-ondrive.ca`
- **Technique:** Subdomain-prefix deception — 'site.com' placed as a label so the URL reads like a legitimate .com host
- **Detection:** Regex URL hostnames for a label literally equal to 'com' or ending '.com-' mid-hostname; high-confidence phishing pattern
- **Source:** phishunt.io (OpenPhish-sourced live feed) — https://phishunt.io/feed.txt
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1649 — Microsoft OneDrive

```text
https://mail.com-onedrive-folder.com
```

- **Domain:** `mail.com-onedrive-folder.com`
- **Technique:** OneDrive shared-folder lure using 'mail.com-' prefix deception to fake a trusted host
- **Detection:** Block registrable domains matching /^com-(onedrive|microsoft|office)/ regardless of subdomain
- **Source:** phishunt.io (OpenPhish-sourced live feed) — https://phishunt.io/feed.txt
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1650 — Microsoft OneDrive

```text
https://site.com-onedrive-folder.com
```

- **Domain:** `site.com-onedrive-folder.com`
- **Technique:** Same com-onedrive-folder.com kit, second subdomain variant for OneDrive document-share phishing
- **Detection:** Alert on multiple distinct subdomains of one newly-registered domain all serving an identical OneDrive sign-in page
- **Source:** phishunt.io (OpenPhish-sourced live feed) — https://phishunt.io/feed.txt
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1651 — Microsoft Hotmail / Outlook

```text
https://usdt.hotmail666.com
```

- **Domain:** `usdt.hotmail666.com`
- **Technique:** Brand-abuse subdomain on hotmail666.com combining crypto (USDT) and Hotmail credential lures
- **Detection:** Enumerate and block all subdomains of hotmail666.com; passive-DNS pivot on the apex
- **Source:** phishunt.io (OpenPhish-sourced live feed) — https://phishunt.io/feed.txt
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1652 — Microsoft Hotmail / Outlook

```text
https://api.hotmail666.com
```

- **Domain:** `api.hotmail666.com`
- **Technique:** Credential-relay/API backend subdomain for the hotmail666.com Hotmail phishing kit
- **Detection:** Watch for XHR/POST traffic to hostnames containing 'hotmail' that are not *.live.com or *.outlook.com
- **Source:** phishunt.io (OpenPhish-sourced live feed) — https://phishunt.io/feed.txt
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1653 — Microsoft Hotmail / Outlook

```text
https://hotmail-two.vercel.app
```

- **Domain:** `hotmail-two.vercel.app`
- **Technique:** Free PaaS (Vercel) hosted fake Hotmail/Outlook sign-in page
- **Detection:** Alert on *.vercel.app, *.onrender.com and *.pages.dev hostnames whose subdomain contains a Microsoft brand token
- **Source:** phishunt.io (OpenPhish-sourced live feed) — https://phishunt.io/feed.txt
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1654 — Microsoft 365

```text
https://microsoft-serverinfra.com
```

- **Domain:** `microsoft-serverinfra.com`
- **Technique:** Brand-impersonation typosquat hosting a Microsoft credential-harvest page
- **Detection:** Alert on newly observed DNS/proxy traffic to hosts matching `microsoft-*infra*` outside Microsoft ASNs
- **Source:** OpenPhish (via phishunt.io) — https://phishunt.io/source/openphish/
- **Status:** active
- **First seen:** 2026-12-13

### mfs-1655 — Microsoft 365 / Azure

```text
http://microsoft-cloudplatform.com
```

- **Domain:** `microsoft-cloudplatform.com`
- **Technique:** Brand-impersonation typosquat serving fake Microsoft cloud sign-in
- **Detection:** Flag plain-HTTP logons to any host containing `microsoft-` plus `cloud|platform` not resolving to Microsoft IP space
- **Source:** OpenPhish (via phishunt.io) — https://phishunt.io/source/openphish/
- **Status:** active
- **First seen:** 2026-12-12

### mfs-1656 — Microsoft 365 / Entra ID

```text
https://help-microsoftonline.com
```

- **Domain:** `help-microsoftonline.com`
- **Technique:** Typosquat prefixing `help-` to microsoftonline to mimic support portal
- **Detection:** Hunt DNS for `*microsoftonline*` apex domains not equal to microsoftonline.com
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-12

### mfs-1657 — Microsoft 365 / Entra ID

```text
https://microsoftonlne.com
```

- **Domain:** `microsoftonlne.com`
- **Technique:** Omitted-character typosquat of login.microsoftonline.com
- **Detection:** Levenshtein distance <=2 match against `microsoftonline.com` in proxy logs
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-12

### mfs-1658 — Microsoft 365 / Entra ID

```text
https://microsoftonline.site
```

- **Domain:** `microsoftonline.site`
- **Technique:** Exact-string typosquat on a cheap TLD (.site)
- **Detection:** Block `microsoftonline.*` on any TLD other than .com
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-12

### mfs-1659 — Microsoft

```text
https://micr0soft.app
```

- **Domain:** `micr0soft.app`
- **Technique:** Homoglyph typosquat (zero for 'o') on .app
- **Detection:** Regex proxy logs for `micr[0o]s[0o]ft` where the string is not exactly `microsoft`
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-12

### mfs-1660 — Microsoft

```text
https://microsofttec.com
```

- **Domain:** `microsofttec.com`
- **Technique:** Brand+keyword typosquat posing as Microsoft tech support
- **Detection:** Alert on newly registered domains starting `microsoft` with no Microsoft-owned WHOIS/registrar
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-12

### mfs-1661 — Outlook / Microsoft 365

```text
https://outlooksupport.services
```

- **Domain:** `outlooksupport.services`
- **Technique:** Brand+keyword typosquat on .services TLD, support-themed lure
- **Detection:** Block `.services` and `.shop` TLDs containing `outlook` or `microsoft`
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-12

### mfs-1662 — Outlook / Microsoft 365

```text
https://outlookreading.com
```

- **Domain:** `outlookreading.com`
- **Technique:** Brand+keyword typosquat mimicking Outlook reading pane / message lure
- **Detection:** DNS hunt for apex domains beginning `outlook` registered in the last 14 days
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-12

### mfs-1663 — Outlook / Microsoft 365

```text
https://outlookaim.com
```

- **Domain:** `outlookaim.com`
- **Technique:** Brand typosquat; sibling of previously reported outlookaim.net
- **Detection:** Correlate same-name apex across multiple TLDs as one actor cluster
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-12

### mfs-1664 — Outlook / Microsoft 365

```text
https://outlook67.shop
```

- **Domain:** `outlook67.shop`
- **Technique:** Numbered brand typosquat on .shop (bulk-registered series)
- **Detection:** Regex `outlook[0-9]{1,3}\.(shop|top|online)` in DNS/proxy telemetry
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-12

### mfs-1665 — Microsoft 365 / Entra ID

```text
https://review-microsoftonline.com
```

- **Domain:** `review-microsoftonline.com`
- **Technique:** Typosquat prefixing `review-` for account-review credential lure
- **Detection:** Flag `*-microsoftonline.com` and `microsoftonline-*.com` hostnames
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1666 — Microsoft 365 / Exchange Online

```text
https://smtp-microsoft.live
```

- **Domain:** `smtp-microsoft.live`
- **Technique:** Infrastructure-themed typosquat (SMTP relay lure) on .live
- **Detection:** Alert on mail-infra keywords (`smtp`,`mx`,`relay`) combined with `microsoft` in non-Microsoft domains
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1667 — Microsoft Defender / Microsoft 365

```text
https://msdefender-microsoft.com
```

- **Domain:** `msdefender-microsoft.com`
- **Technique:** Security-product impersonation typosquat (quarantine/alert lure)
- **Detection:** Block the `msdefender-microsoft.*` cluster across all TLDs
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1668 — Microsoft Defender / Microsoft 365

```text
https://msdefender-microsoft.org
```

- **Domain:** `msdefender-microsoft.org`
- **Technique:** Security-product impersonation typosquat, multi-TLD bulk registration
- **Detection:** Pivot on shared registrar/NS for `msdefender-microsoft` to find siblings
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1669 — Microsoft Defender / Microsoft 365

```text
https://msdefender-microsoft.info
```

- **Domain:** `msdefender-microsoft.info`
- **Technique:** Security-product impersonation typosquat on .info
- **Detection:** Treat `.info`/`.store` + `microsoft` as high-risk and block by default
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1670 — Microsoft Defender / Microsoft 365

```text
https://msdefender-microsoft.store
```

- **Domain:** `msdefender-microsoft.store`
- **Technique:** Security-product impersonation typosquat on .store
- **Detection:** Alert on any `msdefender*` domain resolving outside Microsoft ASN 8075
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1671 — Microsoft

```text
https://microsoft-safety.help
```

- **Domain:** `microsoft-safety.help`
- **Technique:** Safety/security-themed typosquat on .help TLD
- **Detection:** Block `.help` TLD domains containing `microsoft`, `outlook` or `office`
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1672 — Microsoft 365

```text
https://microsoft-service-center.online
```

- **Domain:** `microsoft-service-center.online`
- **Technique:** Support-center themed typosquat on .online
- **Detection:** Hunt `microsoft-*center*` and `*-service-center*` hostnames in HTTP logs
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1673 — Microsoft Azure / Microsoft 365

```text
https://microsoft-cloudinfra.com
```

- **Domain:** `microsoft-cloudinfra.com`
- **Technique:** Cloud-infrastructure themed typosquat (bulk-registered cluster)
- **Detection:** Block the `microsoft-cloud*`/`microsoft-virtual*`/`microsoft-compute*` cluster wholesale
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1674 — Microsoft Azure

```text
https://microsoft-cloudresources.com
```

- **Domain:** `microsoft-cloudresources.com`
- **Technique:** Cloud-resource themed typosquat in same-day bulk registration batch
- **Detection:** Group newly registered `microsoft-*` domains by registration date to spot batches
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1675 — Microsoft Azure

```text
https://microsoft-computeservices.com
```

- **Domain:** `microsoft-computeservices.com`
- **Technique:** Azure compute-themed typosquat
- **Detection:** Alert when Azure-keyword lookalike domains appear in Entra sign-in referrers
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1676 — Microsoft Azure

```text
https://microsoft-virtualservers.com
```

- **Domain:** `microsoft-virtualservers.com`
- **Technique:** Azure VM-themed typosquat
- **Detection:** Flag `microsoft-virtual*` apex domains, none of which are Microsoft-owned
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1677 — Microsoft Azure

```text
https://microsoft-virtualcompute.com
```

- **Domain:** `microsoft-virtualcompute.com`
- **Technique:** Azure VM-themed typosquat, same bulk batch
- **Detection:** Pivot WHOIS creation timestamp to enumerate the full same-minute batch
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1678 — Microsoft Azure

```text
https://microsoft-vpshosting.com
```

- **Domain:** `microsoft-vpshosting.com`
- **Technique:** Hosting-themed typosquat used for sign-in lures and infra staging
- **Detection:** Block `microsoft-*hosting*` and `microsoft-iis*` lookalikes at the resolver
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1679 — Microsoft

```text
https://microsoft-iis.com
```

- **Domain:** `microsoft-iis.com`
- **Technique:** Product-name typosquat (IIS) used as credential-page host
- **Detection:** Any `microsoft-<product>.com` apex not in Microsoft's published domain list is suspicious
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1680 — Microsoft 365

```text
https://microsoftapp.xyz
```

- **Domain:** `microsoftapp.xyz`
- **Technique:** Brand typosquat on .xyz
- **Detection:** Block `.xyz`/`.baby`/`.bid` novelty TLDs containing `microsoft`
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1681 — Microsoft

```text
https://microsoft.baby
```

- **Domain:** `microsoft.baby`
- **Technique:** Exact brand name on novelty TLD (.baby) — brand-abuse squat
- **Detection:** Alert on `microsoft.<any-TLD>` resolutions not matching Microsoft's registered TLD set
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1682 — Office 365 / Microsoft 365

```text
https://ai-office365.com
```

- **Domain:** `ai-office365.com`
- **Technique:** Copilot/AI-themed brand typosquat
- **Detection:** Hunt `ai-office365`, `ai-outlook`, `copilot-*` lookalikes in email link telemetry
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1683 — Outlook / Microsoft account

```text
https://account-outlook.com
```

- **Domain:** `account-outlook.com`
- **Technique:** Account-verification themed typosquat
- **Detection:** Block `account-outlook`/`outlook-account` permutations at the mail gateway
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1684 — Outlook / Microsoft 365

```text
https://outlook-ai.com
```

- **Domain:** `outlook-ai.com`
- **Technique:** AI-feature themed brand typosquat
- **Detection:** Flag new `outlook-*.com` registrations referenced in inbound email links
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1685 — Outlook / Microsoft 365

```text
https://outlookcorp.net
```

- **Domain:** `outlookcorp.net`
- **Technique:** Corporate-webmail themed typosquat
- **Detection:** Alert on `outlook`+`corp|business|enterprise` apex domains outside Microsoft ASNs
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1686 — Outlook / Microsoft 365

```text
https://outlookaide.com
```

- **Domain:** `outlookaide.com`
- **Technique:** Support/assistant themed brand typosquat
- **Detection:** Fuzzy-match inbound link hostnames against `outlook` with one added word
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1687 — Outlook / Microsoft 365

```text
https://outlook66.shop
```

- **Domain:** `outlook66.shop`
- **Technique:** Numbered brand typosquat on .shop (bulk series with outlook12/outlook67)
- **Detection:** Regex `outlook\d{2}\.shop` to catch the whole numbered series
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1688 — Outlook / Microsoft 365

```text
https://outlook12.shop
```

- **Domain:** `outlook12.shop`
- **Technique:** Numbered brand typosquat on .shop, same bulk-registration cluster
- **Detection:** Block `.shop` entirely for corporate browsing; it carries near-zero legitimate webmail
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-11

### mfs-1689 — Microsoft Teams

```text
https://teams-microsoft.app
```

- **Domain:** `teams-microsoft.app`
- **Technique:** Teams meeting-invite themed typosquat on .app
- **Detection:** Hunt `teams-microsoft*`/`microsoft-teams*` apex domains in calendar-invite and chat links
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1690 — Microsoft OneDrive

```text
https://rados-onedrive.com
```

- **Domain:** `rados-onedrive.com`
- **Technique:** Targeted `<victim-brand>-onedrive` file-share lure (document-share phishing)
- **Detection:** Regex `[a-z0-9-]+-onedrive\.(com|net)` — the `<org>-onedrive` pattern is a recurring kit convention
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1691 — Microsoft OneDrive

```text
https://climateexperts-onedrive.com
```

- **Domain:** `climateexperts-onedrive.com`
- **Technique:** Targeted `<victim-brand>-onedrive` file-share lure
- **Detection:** Alert when an org's own name appears concatenated with `-onedrive`/`-microsoft` in a hostname
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-09

### mfs-1692 — Outlook / MSN / Microsoft account

```text
https://outlookmsn.com
```

- **Domain:** `outlookmsn.com`
- **Technique:** Dual-brand concatenation typosquat
- **Detection:** Flag hostnames concatenating two Microsoft brands (outlook+msn, hotmail+live)
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1693 — Outlook / Microsoft 365

```text
https://outlookinvest.top
```

- **Domain:** `outlookinvest.top`
- **Technique:** Brand typosquat on .top paired with investment-scam lure
- **Detection:** Block `.top` TLD; cluster `outlookinvest.*` across TLDs as one actor
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1694 — Outlook / Microsoft 365

```text
https://outlookinvest.online
```

- **Domain:** `outlookinvest.online`
- **Technique:** Brand typosquat on .online, sibling of outlookinvest.top
- **Detection:** Same-SLD-multi-TLD registration is a strong bulk-kit signal; block both
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1695 — Outlook / Microsoft 365

```text
https://outlook-891200.com
```

- **Domain:** `outlook-891200.com`
- **Technique:** Random-numeric brand typosquat (algorithmically generated pair)
- **Detection:** Regex `outlook-\d{4,}` and `\d{4,}-outlook` to catch generated pairs
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1696 — Outlook / Microsoft 365

```text
https://891200-outlook.com
```

- **Domain:** `891200-outlook.com`
- **Technique:** Random-numeric brand typosquat, mirror of outlook-891200.com
- **Detection:** Pivot on identical numeric token across hostnames to enumerate the cluster
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1697 — Microsoft 365 / Entra ID

```text
https://microsoftlogin.online
```

- **Domain:** `microsoftlogin.online`
- **Technique:** Direct sign-in-page impersonation typosquat on .online
- **Detection:** Block any hostname containing `microsoftlogin` or `login-microsoft` outside Microsoft space
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1698 — Microsoft 365

```text
https://microsoftepro.com
```

- **Domain:** `microsoftepro.com`
- **Technique:** Inserted-character typosquat in the `microsoftspro/microsoftpro` cluster
- **Detection:** Cluster `microsoft[a-z]pro`/`microsofts?pro` variants; several are already confirmed phish
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1699 — Microsoft

```text
https://microsoftthuum.com
```

- **Domain:** `microsoftthuum.com`
- **Technique:** Nonsense-suffix brand typosquat (registrar-bulk pattern)
- **Detection:** Alert on `microsoft`+random-string apexes created in the last 7 days
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1700 — Outlook / Microsoft account

```text
https://personal-outlook.com
```

- **Domain:** `personal-outlook.com`
- **Technique:** Personal-vs-work account themed typosquat
- **Detection:** Hunt `personal-outlook`, `get-outlook`, `my-outlook` style hostnames in mail links
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-09

### mfs-1701 — Outlook / Microsoft 365

```text
https://get-outlook.com
```

- **Domain:** `get-outlook.com`
- **Technique:** Fake app-download/sign-in typosquat
- **Detection:** Flag `get-<brand>.com` download-lure domains at the proxy
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-09

### mfs-1702 — Office 365 / Microsoft 365

```text
https://office365securedmssg.com
```

- **Domain:** `office365securedmssg.com`
- **Technique:** Secure-message (encrypted email) themed credential-harvest typosquat
- **Detection:** Regex `office365.*(secure|securedmssg|message|encrypt)` — classic secure-doc lure naming
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-09

### mfs-1703 — Office 365 / Microsoft 365

```text
https://office365guys.com
```

- **Domain:** `office365guys.com`
- **Technique:** Brand typosquat used for Office 365 sign-in pages
- **Detection:** Block all non-Microsoft apex domains containing `office365`
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-09

### mfs-1704 — Microsoft Teams / Microsoft 365

```text
https://microsoftinstamessenger.live
```

- **Domain:** `microsoftinstamessenger.live`
- **Technique:** Fake Microsoft messenger app typosquat on .live
- **Detection:** Alert on `.live` TLD plus `microsoft`; Microsoft does not use third-party .live brand domains
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-09

### mfs-1705 — Microsoft

```text
https://micr0soft.bid
```

- **Domain:** `micr0soft.bid`
- **Technique:** Homoglyph typosquat (zero for 'o') on .bid
- **Detection:** Punycode/homoglyph normalize hostnames, then exact-match against `microsoft`
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-09

### mfs-1706 — Microsoft 365 / Entra ID

```text
https://micr0s0ftnlline365.com
```

- **Domain:** `micr0s0ftnlline365.com`
- **Technique:** Double homoglyph + 'nlline' substitution for microsoftonline365
- **Detection:** Normalize 0→o and rn/nl→m/li before comparing hostnames to Microsoft brand terms
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-09

### mfs-1707 — Azure AD / Entra ID

```text
https://azure-microsoftonline.com
```

- **Domain:** `azure-microsoftonline.com`
- **Technique:** Azure-prefixed microsoftonline typosquat for tenant sign-in lures
- **Detection:** Any `*microsoftonline*` apex other than microsoftonline.com in Entra sign-in logs is hostile
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-09

### mfs-1708 — Hotmail / Microsoft account

```text
https://hotmaillove.com
```

- **Domain:** `hotmaillove.com`
- **Technique:** Hotmail brand typosquat
- **Detection:** Block non-Microsoft apex domains containing `hotmail`
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-09

### mfs-1709 — Outlook / Microsoft 365

```text
https://outlookmcp.com
```

- **Domain:** `outlookmcp.com`
- **Technique:** MCP/AI-integration themed brand typosquat
- **Detection:** Watch for AI-tooling keywords (mcp, copilot, agent) fused to Microsoft brands in new domains
- **Source:** phishunt.io newly registered Microsoft phishing domains — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-08

### mfs-1710 — Microsoft 365

```text
https://windows-security-365.online
```

- **Domain:** `windows-security-365.online`
- **Technique:** Typosquat/brand-combo domain staging a fake Windows/Microsoft security sign-in prompt
- **Detection:** Alert on newly registered domains combining 'windows'/'security'/'365' tokens resolving within 7 days of first DNS answer
- **Source:** phishunt.io (newly registered Microsoft domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1711 — Microsoft Live / Microsoft account

```text
https://microsoftliveauth.com
```

- **Domain:** `microsoftliveauth.com`
- **Technique:** Typosquat posing as a Microsoft Live authentication endpoint
- **Detection:** Proxy-block hostnames matching /microsoft.*(auth|login|live)/ that are not under microsoft.com/live.com/microsoftonline.com
- **Source:** phishunt.io (newly registered Microsoft domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1712 — Microsoft 365 / Entra ID

```text
https://microsoftonlinesecurity.com
```

- **Domain:** `microsoftonlinesecurity.com`
- **Technique:** Typosquat of login.microsoftonline.com security-alert lure
- **Detection:** Hunt DNS for *microsoftonline* labels not terminating in microsoftonline.com; prior sibling microsoftonlinesecurity.shop already blocked
- **Source:** phishunt.io (newly registered Microsoft domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1713 — Microsoft 365 (Exchange Online)

```text
https://microsoft365emailessentil.com
```

- **Domain:** `microsoft365emailessentil.com`
- **Technique:** Misspelled 'essentil' typosquat for mailbox/quarantine credential lure
- **Detection:** Flag Levenshtein-near misspellings of 'essentials'/'exchange' bundled with 'microsoft365'
- **Source:** phishunt.io (newly registered Microsoft domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1714 — Microsoft Edge / Microsoft account

```text
https://microsoftedge6332668.work
```

- **Domain:** `microsoftedge6332668.work`
- **Technique:** Brand + random-digit typosquat on cheap .work TLD
- **Detection:** Alert on brand-name domains with 5+ trailing digits on .work/.top/.shop TLDs
- **Source:** phishunt.io (newly registered Microsoft domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1715 — Microsoft 365

```text
https://microsoftorg.com
```

- **Domain:** `microsoftorg.com`
- **Technique:** Typosquat implying a Microsoft organizational/tenant portal
- **Detection:** Block registrable domains that concatenate 'microsoft' with a TLD-like token ('org','net','com')
- **Source:** phishunt.io (newly registered Microsoft domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1716 — Microsoft

```text
https://microsofts.win
```

- **Domain:** `microsofts.win`
- **Technique:** Pluralized typosquat on .win TLD
- **Detection:** Hunt for 'microsofts'/'micr0soft' variants; .win is near-zero-legitimacy for enterprise traffic
- **Source:** phishunt.io (newly registered Microsoft domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1717 — Microsoft Outlook

```text
https://outlook95.shop
```

- **Domain:** `outlook95.shop`
- **Technique:** Numbered Outlook typosquat farm on .shop (sibling of outlook66/67/12.shop)
- **Detection:** Regex ^outlook[0-9]{1,3}\.shop$ on DNS/proxy logs — the actor is enumerating the whole range
- **Source:** phishunt.io (newly registered Microsoft domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1718 — Microsoft Outlook

```text
https://outlook94.shop
```

- **Domain:** `outlook94.shop`
- **Technique:** Numbered Outlook typosquat farm on .shop
- **Detection:** Regex ^outlook[0-9]{1,3}\.shop$; block the TLD+keyword pair wholesale
- **Source:** phishunt.io (newly registered Microsoft domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-13

### mfs-1719 — Microsoft Outlook

```text
https://outlook90.shop
```

- **Domain:** `outlook90.shop`
- **Technique:** Numbered Outlook typosquat farm on .shop
- **Detection:** Regex ^outlook[0-9]{1,3}\.shop$; correlate NS/registrar with outlook95/94.shop
- **Source:** phishunt.io (newly registered Microsoft domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-13

### mfs-1720 — Microsoft Outlook

```text
https://outlook.cymru
```

- **Domain:** `outlook.cymru`
- **Technique:** Exact brand label on an unusual ccTLD (.cymru) for webmail sign-in lure
- **Detection:** Alert on exact-match 'outlook'/'microsoft'/'office365' second-level labels on non-Microsoft TLDs
- **Source:** phishunt.io (newly registered Microsoft domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-13

### mfs-1721 — Microsoft 365 / SharePoint

```text
https://view-microsoft.com
```

- **Domain:** `view-microsoft.com`
- **Technique:** 'View document' prefix typosquat for shared-file credential lure
- **Detection:** Hunt hyphenated verb+brand domains (view-, open-, secure-, review-microsoft) in email URL telemetry
- **Source:** phishunt.io (newly registered Microsoft domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-13

### mfs-1722 — Microsoft Forms / Microsoft 365

```text
https://uqo-forms-cloud-microsoft.online
```

- **Domain:** `uqo-forms-cloud-microsoft.online`
- **Technique:** Random-prefix multi-hyphen subdomain-style domain mimicking Microsoft Forms cloud
- **Detection:** Flag domains with 3+ hyphens containing 'microsoft' plus a random 3-char prefix on .online
- **Source:** phishunt.io (newly registered Microsoft domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-13

### mfs-1723 — Microsoft 365

```text
https://hub-microsoft.com
```

- **Domain:** `hub-microsoft.com`
- **Technique:** Hyphenated brand-suffix typosquat posing as a Microsoft portal hub
- **Detection:** Block /^[a-z]+-microsoft\.(com|net|org)$/ that is not an owned Microsoft property
- **Source:** phishunt.io (newly registered Microsoft domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-13

### mfs-1724 — Hotmail / Microsoft account

```text
https://hotmail-microsoft.com
```

- **Domain:** `hotmail-microsoft.com`
- **Technique:** Dual-brand typosquat (Hotmail+Microsoft) for consumer account sign-in theft
- **Detection:** Alert when two Microsoft brand tokens appear in one registrable domain
- **Source:** phishunt.io (newly registered Microsoft domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-13

### mfs-1725 — Microsoft 365

```text
https://customer-microsoft.com
```

- **Domain:** `customer-microsoft.com`
- **Technique:** Fake 'customer support' brand-suffix typosquat
- **Detection:** Same /^[a-z]+-microsoft\./ rule; pair with mail-gateway URL rewriting on first-seen domains
- **Source:** phishunt.io (newly registered Microsoft domains) — https://phishunt.io/newregistration/microsoft/
- **Status:** active
- **First seen:** 2026-12-13

### mfs-1726 — Microsoft 365 (fake 'Email Security Login')

```text
https://file-share-detail.web.app
```

- **Domain:** `file-share-detail.web.app`
- **Technique:** HTML-attachment kit ('December Salaris Bonus') hiding cloned lure in a display:none div, exfil to Telegram Bot API
- **Detection:** Proxy logs: any GET of /bel.js on *.web.app, and HTML attachments opened from a mail client followed by api.telegram.org or ip-api.com contact
- **Source:** Threadlinqs Intelligence (TL-2026-8238) — https://intel.threadlinqs.com/threat/TL-2026-8238
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1727 — Microsoft 365

```text
https://file-share-detail.web.app/bel.js
```

- **Domain:** `file-share-detail.web.app`
- **Technique:** Stage-2 credential-harvest JavaScript served to victim browsers from a Firebase-hosted site
- **Detection:** Treat any client fetching /bel.js as a confirmed victim; reset that user's M365 credentials
- **Source:** Threadlinqs Intelligence (TL-2026-8238) — https://intel.threadlinqs.com/threat/TL-2026-8238
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1728 — Microsoft 365 / Entra ID

```text
https://deck-luck.com
```

- **Domain:** `deck-luck.com`
- **Technique:** AiTM reverse-proxy relay (Hostile Harbor / RedLogin variant) behind Cloudflare Turnstile; relays MFA and registers a NO_DEVICE TOTP authenticator
- **Detection:** Entra ID audit: registration of a security-info method named 'NO_DEVICE' within ~20s of sign-in — highest-fidelity signal for this kit
- **Source:** Threadlinqs Intelligence (TL-2026-8272) — https://intel.threadlinqs.com/threat/TL-2026-8272
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1729 — Microsoft 365 / Entra ID

```text
https://manlivep.org
```

- **Domain:** `manlivep.org`
- **Technique:** Prior AiTM relay host for the same Hostile Harbor kit (traffic moved to deck-luck.com on 2026-12-02)
- **Detection:** Retro-hunt proxy and Entra sign-in logs for this host before 2026-12-02; datacenter IPs were served decoy 404/500 pages
- **Source:** Threadlinqs Intelligence (TL-2026-8272) — https://intel.threadlinqs.com/threat/TL-2026-8272
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1730 — Microsoft 365 (via fake Zoom/'Anthropic AI preview' webinar lure)

```text
https://us968web-zoom.us
```

- **Domain:** `us968web-zoom.us`
- **Technique:** Multi-hop lure (spoofed GoTo Webinar sender → zpr.io shortener → Cloudflare CAPTCHA → slider CAPTCHA) ending on replica Microsoft and Google sign-in pages
- **Detection:** Block zpr.io-originating chains to *-zoom.us hosts; reset credentials for any user who reached a slider-CAPTCHA page on this host
- **Source:** Threadlinqs Intelligence (TL-2026-7860) / Cofense — https://intel.threadlinqs.com/threat/TL-2026-7860
- **Status:** active
- **First seen:** 2026-12-10

### mfs-1731 — Microsoft 365

```text
https://yjmssdxcsi.jacobsncompany.com
```

- **Domain:** `yjmssdxcsi.jacobsncompany.com`
- **Technique:** AiTM relay landing page (Hostile Harbor kit) behind Cloudflare Turnstile gate
- **Detection:** Alert on randomized 10-char lowercase subdomains on young/compromised parent domains referred to by SendGrid or Smartsheet links
- **Source:** Huntress — https://www.huntress.com/blog/hostile-harbor-phishing-kit
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1732 — Microsoft 365

```text
https://gqitipysyn.xavofflence.com
```

- **Domain:** `gqitipysyn.xavofflence.com`
- **Technique:** AiTM relay landing page (Hostile Harbor), retired 2026-12-03
- **Detection:** Hunt EntraID UserLoginFailed error 7000229 for an unseen app ID 1-7 min before a successful sign-in from a different IP
- **Source:** Huntress — https://www.huntress.com/blog/hostile-harbor-phishing-kit
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1733 — Microsoft 365

```text
https://pvfzfufzek.plandekl.pl
```

- **Domain:** `pvfzfufzek.plandekl.pl`
- **Technique:** AiTM relay landing page (Hostile Harbor) on compromised .pl host
- **Detection:** Flag sign-ins where password stage and MFA stage originate from different ASNs (residential proxy vs. Hostinger/Namecheap VPS)
- **Source:** Huntress — https://www.huntress.com/blog/hostile-harbor-phishing-kit
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1734 — Microsoft 365

```text
https://1cb1532c.doc-expired.pages.dev
```

- **Domain:** `1cb1532c.doc-expired.pages.dev`
- **Technique:** Cloudflare Pages "Document Expired" lure fronting the AiTM kit
- **Detection:** Block/alert on *.pages.dev subdomains containing document/expired/secure tokens in proxy logs
- **Source:** Huntress — https://www.huntress.com/blog/hostile-harbor-phishing-kit
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1735 — Microsoft 365

```text
https://thdferjgfq.zimageeditor.com
```

- **Domain:** `thdferjgfq.zimageeditor.com`
- **Technique:** AiTM relay landing page (Hostile Harbor)
- **Detection:** Correlate Socket.IO WebSocket traffic to deck-luck.com from browser sessions that also hit Microsoft login endpoints
- **Source:** Huntress — https://www.huntress.com/blog/hostile-harbor-phishing-kit
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1736 — Microsoft 365

```text
https://shelngroup.com
```

- **Domain:** `shelngroup.com`
- **Technique:** Typosquat lure page (Shell/Sheln) first-hop in Hostile Harbor chain
- **Detection:** Homoglyph check: 'l'-for-'i' substitutions in brand-like registered domains seen in inbound mail
- **Source:** Huntress — https://www.huntress.com/blog/hostile-harbor-phishing-kit
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1737 — Microsoft 365

```text
https://grupocapp.com/sharedDir
```

- **Domain:** `grupocapp.com`
- **Technique:** First-hop shared-folder lure redirecting to AiTM kit (retired 2026-12-08)
- **Detection:** Hunt URL paths ending /sharedDir or /sharedDoc on non-Microsoft hosts in mail click logs
- **Source:** Huntress — https://www.huntress.com/blog/hostile-harbor-phishing-kit
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1738 — Microsoft 365

```text
https://marutizeolite.com/css/jsc/load/folder/div/
```

- **Domain:** `marutizeolite.com`
- **Technique:** Compromised-site redirector into the AiTM sign-in page
- **Detection:** Alert on deep nonsense path chains (/css/jsc/load/folder/div/<random>/) on legitimate business sites
- **Source:** Huntress — https://www.huntress.com/blog/hostile-harbor-phishing-kit
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1739 — Microsoft 365

```text
https://fenimoraxu.com
```

- **Domain:** `fenimoraxu.com`
- **Technique:** Hostile Harbor landing domain (historical rotation)
- **Detection:** Pivot on registrar/hosting cluster Namecheap + Hostinger with 10-char random subdomain pattern
- **Source:** Huntress — https://www.huntress.com/blog/hostile-harbor-phishing-kit
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1740 — Microsoft 365

```text
https://samoaworshipcentre.shop
```

- **Domain:** `samoaworshipcentre.shop`
- **Technique:** Hostile Harbor landing domain on cheap .shop TLD
- **Detection:** Block newly registered .shop/.xyz domains serving a Microsoft ConvergedSignIn clone
- **Source:** Huntress — https://www.huntress.com/blog/hostile-harbor-phishing-kit
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1741 — Microsoft 365

```text
https://knjigovodstvo-actormm.com
```

- **Domain:** `knjigovodstvo-actormm.com`
- **Technique:** Hostile Harbor landing domain (historical)
- **Detection:** Watch for post-auth registration of a TOTP method named NO_DEVICE (SoftwareTokenActivated) within ~18s of sign-in
- **Source:** Huntress — https://www.huntress.com/blog/hostile-harbor-phishing-kit
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1742 — Microsoft 365

```text
https://kvmfindr.xyz
```

- **Domain:** `kvmfindr.xyz`
- **Technique:** Hostile Harbor landing domain (historical)
- **Detection:** Alert on new inbox rules named '.', '..' or '...' that move mail from a single external domain
- **Source:** Huntress — https://www.huntress.com/blog/hostile-harbor-phishing-kit
- **Status:** active
- **First seen:** 2026-12-14

### mfs-1743 — Microsoft 365

```text
https://lastingonlineexperiences.de
```

- **Domain:** `lastingonlineexperiences.de`
- **Technique:** Credential-harvest host parent domain used in password-protected-PDF bid-invitation campaign
- **Detection:** Hunt *.lastingonlineexperiences.de with ?key= or ?email= query strings in proxy logs
- **Source:** Cofense Phishing Defense Center — https://intel.threadlinqs.com/threat/TL-2026-7739
- **Status:** active
- **First seen:** 2026-12-09

### mfs-1744 — Microsoft 365

```text
https://url7489.newbooker.com/ls/click
```

- **Domain:** `url7489.newbooker.com`
- **Technique:** SendGrid click-tracking wrapper (account 118254266) in the M365 outage "held messages" campaign
- **Detection:** Alert on urlNNNN.<domain>/ls/click wrappers resolving to SendGrid for senders not on your allowlist
- **Source:** Mimecast / Threadlinqs — https://intel.threadlinqs.com/threat/TL-2026-7537
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1745 — Microsoft 365

```text
https://reallifeaccounting.com/themelist0.html
```

- **Domain:** `reallifeaccounting.com`
- **Technique:** Fake Microsoft sign-in landing page (themelist0.html) in outage-restored lure chain
- **Detection:** Hunt for the filename themelist0.html on any host — a reliable fingerprint for this kit
- **Source:** iTnews / Microsoft Threat Intelligence — https://intel.threadlinqs.com/threat/TL-2026-7537
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1746 — Microsoft 365

```text
https://ct118254266.sendgrid.net
```

- **Domain:** `ct118254266.sendgrid.net`
- **Technique:** Abused SendGrid tracking subdomain fronting outage-themed Microsoft phish
- **Detection:** Block ct<accountid>.sendgrid.net CNAMEs tied to the compromised SendGrid account 118254266
- **Source:** Threadlinqs — https://intel.threadlinqs.com/threat/TL-2026-7537
- **Status:** active
- **First seen:** 2026-12-04

### mfs-1747 — Microsoft 365

```text
https://date.now.to
```

- **Domain:** `date.now.to`
- **Technique:** Free dynamic-DNS redirector observed alongside outage-themed M365 phish
- **Detection:** Deny-list free dyn-DNS parents (now.to, mooo.com, chickenkiller.com) at the proxy for sign-in-page categories
- **Source:** Threadlinqs (community-observed) — https://intel.threadlinqs.com/threat/TL-2026-7537
- **Status:** active
- **First seen:** 2026-12-04

## Threat Hunting (KQL — Microsoft Defender XDR)

```kusto
// Network/proxy hits to catalogued fake Microsoft sign-in hosts
let FakeMsHosts = dynamic(["outagerestored.sbs", "outagefixed.sbs", "moments-notice.com", "em4493.moments-notice.com", "planetmaison.com", "em.newbooker.com", "url.newbooker.com", "u113727626.ct.sendgrid.net", "u118250677.ct.sendgrid.net", "domain.onedrive-live-shared-folder-attachment-microsoft365.com", "www.www.znzfgdld.login.microsoftonline-billing-verification-secured-help.51-254-125-38.cpanel.site", "login-outlook365.yzz.me", "notifications.microsoft-ssl.com", "microsoftwordob.blogspot.com", "plugins.sugar-outlook.com", "microsoft365updates.com", "outlookmail.social", "office365licensingsupport.com", "microsoft365businessbasic.com", "microsoft.updata.net.cn", "onedrive.at-us.therelayservice.com", "outlook.verifytoken.com", "outlook.webaccess-alert.com", "microsoftjk.eu.org", "office365.rricrosoft-offices.org", "security.email-microsoft.com", "office365.internal-alerts.com", "reactivar-micr osoft-live.iceiy.com", "microsoft.citrix-sharing.com", "microsoft-alpha.vercel.app", "m.www.znzfgdld.login.microsoftonline-billing-verification-secured-help.51-254-125-38.cpanel.site", "www.m.www.znzfgdld.login.microsoftonline-billing-verification-secured-help.51-254-125-38.cpanel.site", "webmail.login-microsoft-update-billing-online-secure-mainapp.20-14-89-105.cpanel.site", "cpanel.login-microsoft-update-billing-online-secure-mainapp.20-14-89-105.cpanel.site", "www.www.www.login.microsoftonline-billing-verification-secured-help.8-219-97-148.cpanel.site", "aflryvbz.microsoftonline-billing-verification-secured-help.52-234-33-034.cpanel.site", "microsoftonline-billing-verification-secured-help.52-234-33-034.cpanel.site", "rgnmsfve.mgsfpgkn.zyg.login.microsoftonline-billing-verification-secured-help.161-35-102-243.cpanel.site", "www.login.microsoftonline-billing-verification-secured-help.03-129-34-049.cpanel.site", "www.cbndbysw.login.microsoftonline-billing-verification-secured-help.03-129-34-049.cpanel.site", "www.vkpsourd.login.microsoftonline-billing-verification-secured-help.54-037-73-097.cpanel.site", "www.wthpqpte.login.microsoftonline-billing-verification-secured-help.54-037-73-097.cpanel.site", "www.gttgvoej.microsoftonline-billing-verification-secured-help.134-209-251-140.cpanel.site", "www.login.microsoftonline-billing-verification-secured-help.167-71-169-104.cpanel.site", "account.microsoft.signin.resetting.password.21512121.dogsitters.ie", "admin.foroshgahma.com", "objectstorage.us-phoenix-1.oraclecloud.com", "microwindow-e9fvg7ahe0cxf6a6.z02.azurefd.net", "xn--smarktt-y0a.net", "scontitech.emlnk9.com", "scontitech.activehosted.com", "okmjoqzhle.klavontrix.com", "klavontrix.com", "uoowsdiftk.mivorantul.com", "app.naturekojamibaramet.cyou", "naturekojamibaramet.cyou", "businessexperience.cfd", "click.newbooker.com", "em.planetmaison.com", "url2830.planetmaison.com", "login.microsoftonline.rcm-portal.at", "login.microsoftonline.bamboohr.app", "login.m-microsoft.com", "copilot.m365cloud-microsoft.com", "outlookquarantinenotice.com", "hotmail666.com", "9l2v3vupv5.synerghylnksloads.cfd", "tgg5rqrdcb.synerghylnksloads.cfd", "ngjedt0xrv.promtateusachorloadscorp.sbs", "5txpm30dqe.krointechbillpaycheckingusalexingto.sbs", "base-hub-yw7q.p-xxorevv8.workers.dev", "security-awareness.microsoft365.studio", "outlook-notifications.com", "microsofth.com", "smartscreen.microsofth.com", "rewardsplatform.microsofth.com", "random.microsofth.com", "mp.microsofth.com", "learn.microsofth.com", "hostmaster.microsofth.com", "email.microsofth.com", "packaging.onedrive.business", "login.microsoftonline.xrb.okx.mybluehost.me", "mail.login.microsoftonline.xrb.okx.mybluehost.me", "microsoftsignin.azurewebsites.net", "outlookmails.de", "mail.outlookmails.de", "outlook-silk-nine.vercel.app", "jsqnjzyg.login.microsoftonline-billing-verification-secured-help.161-35-102-243.cpanel.site", "test.jsqnjzyg.login.microsoftonline-billing-verification-secured-help.161-35-102-243.cpanel.site", "msteamsjoinmeetinginvite.online", "msteamsjoinmeetinginvites.online", "msteamsmeetings.online", "download-outlook.com", "mylogin-microsoftonline.com", "onedrivesharepointopenspacepresentationdocuments832778328.autos", "onedrive-document-share.com", "microsofteamsetup.top", "microsoft365-app.com", "microsoft-365-user-auth-2-access-private-files.live", "outlooks.life", "outlookmc.com", "outlook-maill.com", "out1ook.vip", "onedrivedoc.net", "office365msangelacmcmahonsolicitormicrosoft.com", "microsoftrnail.com", "microsoftpdf.com", "microsoftonline.dog", "microsoft72000.com", "m-outlook.com", "hotmailmc.org", "outlookmc.org", "outlook-mall.com", "outlook-email.com", "outlook-account.com", "onedrive-doc.com", "microsoftconnectportal.com", "microsoft-en.live", "securite-microsoft.com", "outlookstart.shop", "outlook-serma.com", "microsofts.pro", "microsoftonline-ms.com", "microsoftaideveloper.com", "microsoft364.org", "sync-microsoft.online", "sarahspledgerlakecamp-hotmail.com", "outlookledger.com", "outlooklandscapes.info", "outlookdemo.info", "onedrivetigerp.click", "onedrive-docs.com", "microsoftwera.com", "microsoftrecover.com", "microsoft-mentors.com", "microsoft-auth.online", "galilea-microsoft.com", "360behavioralhealth-microsoft.com", "televisaunivision-onedrive.com", "outlooksync.cfd", "outex-money-outlook.sbs", "onedrivevault.com", "microsoftwarcraft.com", "microsoftsovereigncloud.com", "microsoftperception.com", "microsoftonline-live.com", "microsoftnline-p.net", "microsoftbookingz.top", "microsoftbookingz.com", "microsoft365.studio", "microsoft-support.help", "firewall-onedrive.com", "outlookicon.com", "outlookbot.com", "outlookanalysis.com", "office365accs.com", "microsoftonlinesecurity.shop", "microsoft364.net", "microsoft-tems.com", "microsoft-sap.com", "view-stmt.uprevia.com", "outlook-8.onrender.com", "outlook.accountonline-officeportal.lunarvelvetshell.org", "black-friday-angebote.yann-docs-0112600.workers.dev", "cgfcbftdsf-microsoft-auth-portal.static.hf.space", "ffncthyhhdd-skema-security-portal.static.hf.space", "dfgfgg-skemavision-sparkles.static.hf.space", "67gsf00.3utilities.com", "gmxe3s.studiview.vu", "app.totalesafety.com", "armantejaratmoghadam.ir", "damane.cloud", "yukazimani.com", "chouests.com", "azure-microsoft-account-securitusa.clicketcloud.com", "microsoftaccountverification.validations.repl.co", "auth-outlook-microsoft-account-com-000000000000-redi.s3.ap-northeast-2.amazonaws.com", "workportalsso.com", "ssoeventportal.com", "ssomeetingportal.com", "claudewebinnar.com", "gle-access-eventregister.icu", "passkeyhelpdesk.com", "secure-passkey.com", "add-passkey.com", "salondawajine-onedrive.com", "outlookbiotechnology.com", "office365-upload.click", "microsoftupdateonline.com", "microsoftindiamarketing.com", "microsoft365-notification.com", "microsoft-organization.com", "gata-hotmail.com", "outlookpunjab.com", "onedrivesolutions.com", "onedrivemultipleportraitsshared.com", "microsoftservis.site", "microsoftiletisim.site", "microsoftauth.live", "microsoft-auth-verification.com", "micr0soft.work", "hotmail24.com", "attachment-outlook.com", "outlkook-mail-protection-microsoftau.com", "oss-microsoft.com", "onedrivemainfiledocument.com", "onedrivelogin.sbs", "onedrive-docshare.net", "sharedfile-onedrive.com", "secure-0utlookportal.cloud", "protection-account-microsoft.com", "outlook-cloud-microsoft-aakalgaaaaaahyqdeapmec2bya.com", "microsoftspros.com", "microsofts.org", "micr0soft0365.com", "hotmail2012.com", "docsecur-outlook.tech", "account-security-microsoft.com", "seguranca-microsoft.com", "outlookinloggen.com", "outlookdatestamper.com", "office365.casa", "microsoftoutlookca.com", "microsoftonline-account.com", "microsofte.org", "protection-microsoft.com", "outlooklane.net", "onedrivexzy.cfd", "onedrive-securefile.com", "onedrive-securedocs.com", "onedrive-docs.net", "office365network.com", "office365.nexus", "microsoftspro.com", "microsoftes.com", "microsoft-secure-auth.com", "microsoft-login.dev", "iexplore-microsoft.com", "account-protection-microsoft.com", "account-microsoft.com", "teams-microsoft.com", "sustainability-outlook.com", "procurement-outlook.com", "manufacturing-outlook.com", "outlookworks.digital", "outlookproxy.com", "outlookpoint.digital", "outlookloop.digital", "outlooklane.digital", "outlooklane.com", "office365-app.com", "microsofttoken.org", "microsoftpaint.org", "microsoft-tr.xyz", "microsoft-tr.com", "update-microsoft.help", "shimmick-onedrive.com", "outlooksucksfr.org", "outlookreader.com", "outlook-webmail.com", "outlook-login.com", "onedrivesupport.com", "onedrive-docshare.com", "office365slot.com", "microsoftdns.com", "microsoft-organizations.com", "microsoft-live-online.com", "microsoft-auth-check.com", "micros0ft.tel", "micr0soft.top", "hotmailcoo.com", "ai-outlook.com", "black-friday-angebote.s3.us-east-1.amazonaws.com", "universaltoken.cfd", "access-gate-knssk.b-cdn.net", "access-gate-vyii4.b-cdn.net", "portal-gate-z2vxn.b-cdn.net", "document-cloud.acrobatsadobe.com", "globusmedical.adobesign.com.de", "secure-link-c96a.amcobisolutions.workers.dev", "metro.yahoosign.com", "cisco.yahoosign.com", "nike.yahoosign.com", "porsche.yahoosign.com", "link.m365cloud-microsoft.com", "kora-office365.com", "login.microsoftspros.com", "loginw.microsoftspros.com", "loginlive.microsoftspros.com", "account.microsoftspros.com", "outlook.microsoftspros.com", "aadcdn.microsoftspros.com", "lgincdn.microsoftspros.com", "res.microsoftspros.com", "products.microsoftspros.com", "0nedrive2026docusign.info", "micrsoft-login.com", "myaccount-signin.com", "officeadmin2026.weebly.com", "swisstowerant.com", "neottdesign.com", "autheti.com", "displayresearchinc.org", "c2slogistics.online", "goucairen.com", "intumedias.com", "viraltruewealth.com", "industryspotlightreport.com", "excellcoatings.ca", "telesismgmt.com", "sonicweaversinc.com", "nysndigital.com", "hvacpik.com", "koenig-usa.com", "plymouthdentist.co", "office365mailsecurity.com", "authdocspro.com", "eventcalender-schedule.com", "logon.sharefileselfservices.cloud", "sso-services.com", "newcrowdcapital.com", "darnel.nl", "taskvault.nl", "horizoralabs.com", "trenix.nl", "ventoraco.com", "firmtix.com", "nextaragroup.app", "nexaragroups.com", "nexaragroups.in", "couglesrecycilng.mom", "162.120.17.69:8080", "service-microsoft-panel.observer", "outlookmsp.org", "office365-verify.top", "office365-login.top", "microsoftindia.org", "microsoftgy.com", "microsoftazurecloud.com", "microsoftagentur.com", "microsoft-support.cloud", "hotmail123.com", "0utlook.xyz", "cumminslogistic.kemalradio.com", "householdwares.co", "microsoft-telemetry.at", "teams.microsoftonline-sharepoint.online", "canada.com-microsoft-onedrive.ca", "m365-serviceauth.network", "microsoft.dropcloud.it", "microsoft.account.trustedentity.com", "microsoftuk.co", "ms-account.help", "myaccount.services", "hotmaal.sex", "ionos-outlook.firebaseapp.com", "microsoft-outlook-authen.df.r.appspot.com", "onedrive.xn--microsoftonlne-wlb.com", "onedrive-secure-office365.el.r.appspot.com", "onedrive.com.secure.login.ru.champteks.us", "one-drive.app", "sharepointconnect.online", "shareprint.club", "sharepoint8.com", "mesharepoint.com", "sharepointle.com", "sharepointin.com", "msteamssinvites.help", "microsoftteams.click", "microsoftteams-101.com", "teams-microsoft-online.com", "teams-microsoft-org-l-team-19-dgay3ry6nj9bc.glitch.me", "app-msteams.com.cn", "msn-azure-portal.firebaseapp.com", "msn-azure-portal.web.app", "365-azure.com", "wendralo-azure.life", "microsoftsupport.be", "click5.microsoftsupportcenter.digital", "microsoft-support.website", "wahat-ipp.sa-onedrive.com", "outlook.live", "uttarafoundationbd.microsoftlab.net", "360bh-microsoft.com", "360bh-microsoft.com", "concentra.mountmykey.com", "teams03eu.com", "teams06eu.com", "teams07eu.com", "teamsonline.co", "wallpaperartisan.co.id", "onedrive.new-projctdocz.cfd", "microosoft-teams.com", "microsof-teans.com", "microsoft-teans.com", "microsot-teams.com", "teams-micrsoft.com", "microsot-team.com", "msteams.pro", "team-outlook.com", "sidelight-microsoft.com", "secure-help-outlook.com", "outlookpros.com", "outlook-help.org", "onedrivelive.live", "onedrive365live.com", "office365professionals.com", "norply-microsoft.com", "non-microsoftcloudservice.com", "microsoft-turd.com", "mails-microsoft.com", "hotmai1.top", "onedrivememory.cloud", "microsoftword.cloud", "microsoftsecured.com", "microsoftmeshpack.com", "microsoftaccesshosting.com", "microsoftaccesshosing.com", "hotmailsignaz.com", "hotmailconnect.com", "ho7mail.icu", "booking-microsoft.com", "azure-microsoft.com", "sec-microsoft.com", "outlookguvenliktr.com", "outlookcare.org", "microsoftusa.com", "microsoft-securitycentre.com", "micr0s0ftteam1xol.com", "login-microsoft.cloud", "hotmaills.com", "enstar-onedrive.com", "download-now-microsoft.com", "cases-microsoft.com", "api-cdp-microsoft.win", "account-microsoftprotection.com", "ids1yqvhzc.sharedmsform.com", "sharedmsform.com", "securelogin.qimmxn.icu", "itencrypted.co", "durakdisplay.com", "lvborses.com", "nxinet.com", "inpersonevents.lvborses.com", "accesscode.innovizeltd.com", "innovizeltd.com", "cgi-oi.liveoakfarmsllc.net", "secure-docs.liveoakfarmsllc.net", "liveoakfarmsllc.net", "docusign.cepoffices.com", "cepoffices.co", "secure-file.centralhabitatge.com", "centralhabitatge.com", "secure-file-portal.com", "encryptedfolder.com", "securemailencryptit.com", "pdfxcloud.com", "ankportal.com", "itencrypted.co", "thenextplanet.cfd", "immersive.cfd", "planer7.online", "sessivesnet.us", "boltonmassachusetts.us", "uggsbootsoutletonlines.us", "powerlivings.com", "pilschip.com", "cmfbadminton.com", "adastraerrans.com", "jona-construction.com", "alliadesigns.co", "healthy39.co", "szwhtl.com", "antaiyimin.com", "durakdisplay.com", "kecifang.com", "travestiilan.com", "uouso.net", "liva-fit.com", "haoekang.com", "nngresearch.net", "albairaqllc.com", "nsboards.com", "lvborses.com", "opticaberl.com", "tardgvhse.com", "nctravelme.net", "nxinet.com", "ircjunx.com", "sucosos.com", "schunk-usa.com", "magna-ss.com", "mahogany-records.com", "patousducourtaou.com", "unitedkrew.com", "zakosta.info", "afkarperfumes.com", "wbconnecticut.net", "cncsinks.com", "zhifabiao.com", "szfeisi.com", "faxtronics.com", "coserflwang.com", "inetcities.net", "theaxisrpo.com", "zbxyom.com", "cfhlsmgs.com", "protectionwire.com", "media2memories.com", "spindleberryinns.co.uk", "support.microsoftonline-sharepoint.online", "tap.microsoftonline-auth.com", "microsoftupgrade.tech", "microsoft365mailreply.digital", "microsoft-vn.com", "microsoft-edge.top", "hotmails.tech", "hotmails.space", "hotmails.online", "micr0s0ft.xyz", "outlooksucks.xyz", "outlookaim.net", "microsoftcum.com", "hotmailstore.com", "centric-microsoftpractice.com", "beasleyallen-microsoft.com", "microsoft-login.online", "microsoft.authorised-support.com", "microsoftquarantine.authorised-support.com", "support.m365-microsoft.com", "reactivar-microsoft-365.iceiy.com", "go.outlooksmnail.top", "accountsloginreview.blob.core.windows.net", "qr9kjmfp46haur.z22.web.core.windows.net", "dr-director.com", "scopeview.cc", "login-hotmaii.com", "office365login-1f9d1.web.app", "web3.outlook1.cc", "mm-lasertechnik.lastingonlineexperiences.de", "nbpn.lastingonlineexperiences.de", "slotpastimaxwin50jt.online", "storage.googleapis.com", "s3.us-east-1.amazonaws.com", "lp.constantcontactpages.com", "office.com-access-sharepoint.com", "picis.net", "vinicious.picis.net", "verify.picis.net", "queeenspropertyservices.ca", "valoufroo.in.net", "2fa.valoufroo.in.net", "microsoft.o356.ee", "outlook-mailer.com", "verificarcuenta-micros0ft2026way.zya.me", "microsoft0117.vercel.app", "creyt.cl", "alliadesigns.com", "itencrypted.com", "form-viva.site", "yzhrope.com", "travelzens.com", "glamourevive.com", "lcscenter.com", "planer7.com", "householdwares.com", "healthy39.com", "nngresearch.com", "cepoffices.com", "microsoft-teams-web.com", "microsoft-webteams.com", "microsoft-teams-online.com", "microsoft-online.gr", "site.com-microsoftonline-ondrive.ca", "mail.com-onedrive-folder.com", "site.com-onedrive-folder.com", "usdt.hotmail666.com", "api.hotmail666.com", "hotmail-two.vercel.app", "microsoft-serverinfra.com", "microsoft-cloudplatform.com", "help-microsoftonline.com", "microsoftonlne.com", "microsoftonline.site", "micr0soft.app", "microsofttec.com", "outlooksupport.services", "outlookreading.com", "outlookaim.com", "outlook67.shop", "review-microsoftonline.com", "smtp-microsoft.live", "msdefender-microsoft.com", "msdefender-microsoft.org", "msdefender-microsoft.info", "msdefender-microsoft.store", "microsoft-safety.help", "microsoft-service-center.online", "microsoft-cloudinfra.com", "microsoft-cloudresources.com", "microsoft-computeservices.com", "microsoft-virtualservers.com", "microsoft-virtualcompute.com", "microsoft-vpshosting.com", "microsoft-iis.com", "microsoftapp.xyz", "microsoft.baby", "ai-office365.com", "account-outlook.com", "outlook-ai.com", "outlookcorp.net", "outlookaide.com", "outlook66.shop", "outlook12.shop", "teams-microsoft.app", "rados-onedrive.com", "climateexperts-onedrive.com", "outlookmsn.com", "outlookinvest.top", "outlookinvest.online", "outlook-891200.com", "891200-outlook.com", "microsoftlogin.online", "microsoftepro.com", "microsoftthuum.com", "personal-outlook.com", "get-outlook.com", "office365securedmssg.com", "office365guys.com", "microsoftinstamessenger.live", "micr0soft.bid", "micr0s0ftnlline365.com", "azure-microsoftonline.com", "hotmaillove.com", "outlookmcp.com", "windows-security-365.online", "microsoftliveauth.com", "microsoftonlinesecurity.com", "microsoft365emailessentil.com", "microsoftedge6332668.work", "microsoftorg.com", "microsofts.win", "outlook95.shop", "outlook94.shop", "outlook90.shop", "outlook.cymru", "view-microsoft.com", "uqo-forms-cloud-microsoft.online", "hub-microsoft.com", "hotmail-microsoft.com", "customer-microsoft.com", "file-share-detail.web.app", "file-share-detail.web.app", "deck-luck.com", "manlivep.org", "us968web-zoom.us", "yjmssdxcsi.jacobsncompany.com", "gqitipysyn.xavofflence.com", "pvfzfufzek.plandekl.pl", "1cb1532c.doc-expired.pages.dev", "thdferjgfq.zimageeditor.com", "shelngroup.com", "grupocapp.com", "marutizeolite.com", "fenimoraxu.com", "samoaworshipcentre.shop", "knjigovodstvo-actormm.com", "kvmfindr.xyz", "lastingonlineexperiences.de", "url7489.newbooker.com", "reallifeaccounting.com", "ct118254266.sendgrid.net", "date.now.to"]);
DeviceNetworkEvents
| where RemoteUrl has_any (FakeMsHosts) or RemoteDomain in~ (FakeMsHosts)
| project Timestamp, DeviceName, InitiatingProcessAccountUpn, RemoteUrl, RemoteIP
```

> URLs rotate fast; block the hosts and hunt the technique, not just the literal URL.

