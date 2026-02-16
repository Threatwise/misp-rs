use crate::errors::ValidationError;
use crate::validation::validators;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributeType {
    // Network
    IpDst,
    IpSrc,
    IpDstPort,
    IpSrcPort,
    Domain,
    DomainIp,
    Url,
    Uri,
    Hostname,
    Port,
    HostnamePort,
    Asn,
    AS,
    MacAddress,
    MacEui64,
    PatternInTraffic,
    Stix2Pattern,
    JabberId,
    Cortex,
    Boolean,
    Float,
    Integer,
    UserAgent,
    HttpMethod,
    CommunityId,
    Cookie,
    OnionAddress,
    Bro,
    Zeek,
    
    // File hashes
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha512_224,
    Sha512_256,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    Ssdeep,
    Imphash,
    Impfuzzy,
    Pehash,
    Cdhash,
    Thash,
    Tlsh,
    Telfhash,
    Authentihash,
    Vhash,
    DomHash,

    // File metadata
    Filename,
    FilenamePattern,
    FilenameMd5,
    FilenameSha1,
    FilenameSha224,
    FilenameSha256,
    FilenameSha384,
    FilenameSha512,
    FilenameSha512_224,
    FilenameSha512_256,
    FilenameSha3_224,
    FilenameSha3_256,
    FilenameSha3_384,
    FilenameSha3_512,
    FilenameAuthentihash,
    FilenameImpfuzzy,
    FilenameImphash,
    FilenamePehash,
    FilenameSsdeep,
    FilenameTlsh,
    FilenameVhash,
    SizeInBytes,
    MimeType,
    PatternInFile,
    PatternInMemory,
    Pdb,

    // Email
    Email,
    EmailDst,
    EmailDstDisplayName,
    EmailSrc,
    EmailSrcDisplayName,
    EmailSubject,
    EmailReplyTo,
    EmailXMailer,
    EmailMimeBoundary,
    EmailThreadIndex,
    EmailAttachment,
    EmailBody,
    EmailHeader,
    EmailMessageId,
    Dkim,
    DkimSignature,

    // Malware/Persistence
    MalwareSample,
    MalwareType,
    MalwareAlias,
    Mutex,
    NamedPipe,
    RegistryKey,
    RegKey,
    RegValue,
    RegKeyValue,

    // Vulnerability
    Vulnerability,
    Weakness,

    // Financial
    Btc,
    Dash,
    Xmr,
    Iban,
    Bic,
    BankAccountNumber,
    BankAccountNr,
    AbaRtn,
    Bin,
    Prtn,

    // Person/Identity
    TargetUser,
    TargetEmail,
    TargetExternal,
    WhoisRegistrantName,
    WhoisRegistrantEmail,
    FirstName,
    MiddleName,
    LastName,
    FullName,
    PhoneNumber,
    Address,
    PassportNumber,
    PassportCountry,
    PassportExpiration,
    Nationality,
    VisaNumber,
    DateOfBirth,
    PlaceOfBirth,
    Gender,
    IdentityCardNumber,
    Eppn,

    // Travel/Movement
    IssueDateOfTheVisa,
    PrimaryResidence,
    CountryOfResidence,
    SpecialServiceRequest,
    FrequentTravellerNumber,
    FrequentFlyerNumber,
    PassengerNameRecordLocatorNumber,
    RedressNumber,
    TravelDetails,
    PlacePortOfClearance,
    PlacePortOfOnwardForeignDestination,
    PlacePortOfOriginalEmbarkation,

    // Target Information
    TargetMachine,
    TargetOrg,
    TargetLocation,

    // Social Media
    FacebookId,
    TwitterId,
    GithubUsername,
    TelegramId,
    DiscordId,

    // Whois Extended
    WhoisCreationDate,
    WhoisModificationDate,
    WhoisExpiryDate,
    WhoisRegistrantPhone,
    WhoisRegistrantOrg,
    WhoisRegistrar,

    // GitHub
    GithubRepository,
    GithubOrganisation,

    // Mobile/Apps
    AndroidPackageName,
    IosBundleId,
    MobileApplicationId,
    ChromeExtensionId,

    // Fingerprints
    X509FingerprintMd5,
    X509FingerprintSha1,
    X509FingerprintSha256,
    SshFingerprint,
    HasshMd5,
    HasshServerMd5,
    Ja3FingerprintMd5,
    JarmFingerprint,
    FaviconMmh3,

    // Keys
    PgpKeyId,
    PgpPublicKey,
    PgpPrivateKey,
    SshAuthorizedKeys,

    // Vulnerability Extended
    Cpe,
    Cve,
    Cvss,

    // Development
    GitCommitId,

    // System
    ProcessName,
    ProcessState,
    ServiceName,
    WindowsScheduledTask,
    WindowsServiceName,
    WindowsServiceDisplayname,

    // Campaign
    CampaignId,
    CampaignName,

    // Cloud
    AzureApplicationId,

    // Attribution
    ThreatActor,

    // Financial Extended
    CcNumber,
    PaymentDetails,

    // DNS
    DnsSoaEmail,

    // Other Extended
    Anonymised,

    // Detection Patterns
    Yara,
    Sigma,
    Snort,
    Suricata,

    // Other
    Hex,
    Counter,
    Datetime,
    Link,
    Gene,
    KustoQuery,
    Comment,
    Text,
    Attachment,
    Other,
}

impl AttributeType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::IpDst => "ip-dst",
            Self::IpSrc => "ip-src",
            Self::IpDstPort => "ip-dst|port",
            Self::IpSrcPort => "ip-src|port",
            Self::Domain => "domain",
            Self::DomainIp => "domain|ip",
            Self::Url => "url",
            Self::Uri => "uri",
            Self::Hostname => "hostname",
            Self::Port => "port",
            Self::HostnamePort => "hostname|port",
            Self::Asn => "asn",
            Self::AS => "AS",
            Self::MacAddress => "mac-address",
            Self::MacEui64 => "mac-eui-64",
            Self::PatternInTraffic => "pattern-in-traffic",
            Self::Stix2Pattern => "stix2-pattern",
            Self::JabberId => "jabber-id",
            Self::Cortex => "cortex",
            Self::Boolean => "boolean",
            Self::Float => "float",
            Self::Integer => "integer",
            Self::UserAgent => "user-agent",
            Self::HttpMethod => "http-method",
            Self::CommunityId => "community-id",
            Self::Cookie => "cookie",
            Self::OnionAddress => "onion-address",
            Self::Bro => "bro",
            Self::Zeek => "zeek",
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha224 => "sha224",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
            Self::Sha512_224 => "sha512/224",
            Self::Sha512_256 => "sha512/256",
            Self::Sha3_224 => "sha3-224",
            Self::Sha3_256 => "sha3-256",
            Self::Sha3_384 => "sha3-384",
            Self::Sha3_512 => "sha3-512",
            Self::Ssdeep => "ssdeep",
            Self::Imphash => "imphash",
            Self::Impfuzzy => "impfuzzy",
            Self::Pehash => "pehash",
            Self::Cdhash => "cdhash",
            Self::Thash => "thash",
            Self::Tlsh => "tlsh",
            Self::Telfhash => "telfhash",
            Self::Authentihash => "authentihash",
            Self::Vhash => "vhash",
            Self::DomHash => "dom-hash",
            Self::Filename => "filename",
            Self::FilenamePattern => "filename-pattern",
            Self::FilenameMd5 => "filename|md5",
            Self::FilenameSha1 => "filename|sha1",
            Self::FilenameSha224 => "filename|sha224",
            Self::FilenameSha256 => "filename|sha256",
            Self::FilenameSha384 => "filename|sha384",
            Self::FilenameSha512 => "filename|sha512",
            Self::FilenameSha512_224 => "filename|sha512/224",
            Self::FilenameSha512_256 => "filename|sha512/256",
            Self::FilenameSha3_224 => "filename|sha3-224",
            Self::FilenameSha3_256 => "filename|sha3-256",
            Self::FilenameSha3_384 => "filename|sha3-384",
            Self::FilenameSha3_512 => "filename|sha3-512",
            Self::FilenameAuthentihash => "filename|authentihash",
            Self::FilenameImpfuzzy => "filename|impfuzzy",
            Self::FilenameImphash => "filename|imphash",
            Self::FilenamePehash => "filename|pehash",
            Self::FilenameSsdeep => "filename|ssdeep",
            Self::FilenameTlsh => "filename|tlsh",
            Self::FilenameVhash => "filename|vhash",
            Self::SizeInBytes => "size-in-bytes",
            Self::MimeType => "mime-type",
            Self::PatternInFile => "pattern-in-file",
            Self::PatternInMemory => "pattern-in-memory",
            Self::Pdb => "pdb",
            Self::Email => "email",
            Self::EmailDst => "email-dst",
            Self::EmailDstDisplayName => "email-dst-display-name",
            Self::EmailSrc => "email-src",
            Self::EmailSrcDisplayName => "email-src-display-name",
            Self::EmailSubject => "email-subject",
            Self::EmailReplyTo => "email-reply-to",
            Self::EmailXMailer => "email-x-mailer",
            Self::EmailMimeBoundary => "email-mime-boundary",
            Self::EmailThreadIndex => "email-thread-index",
            Self::EmailAttachment => "email-attachment",
            Self::EmailBody => "email-body",
            Self::EmailHeader => "email-header",
            Self::EmailMessageId => "email-message-id",
            Self::Dkim => "dkim",
            Self::DkimSignature => "dkim-signature",
            Self::MalwareSample => "malware-sample",
            Self::MalwareType => "malware-type",
            Self::MalwareAlias => "malware-alias",
            Self::Mutex => "mutex",
            Self::NamedPipe => "named pipe",
            Self::RegistryKey => "registry-key",
            Self::RegKey => "regkey",
            Self::RegValue => "regvalue",
            Self::RegKeyValue => "regkey|value",
            Self::Vulnerability => "vulnerability",
            Self::Weakness => "weakness",
            Self::Btc => "btc",
            Self::Dash => "dash",
            Self::Xmr => "xmr",
            Self::Iban => "iban",
            Self::Bic => "bic",
            Self::BankAccountNumber => "bank-account-number",
            Self::BankAccountNr => "bank-account-nr",
            Self::AbaRtn => "aba-rtn",
            Self::Bin => "bin",
            Self::Prtn => "prtn",
            Self::TargetUser => "target-user",
            Self::TargetEmail => "target-email",
            Self::TargetExternal => "target-external",
            Self::WhoisRegistrantName => "whois-registrant-name",
            Self::WhoisRegistrantEmail => "whois-registrant-email",
            Self::FirstName => "first-name",
            Self::MiddleName => "middle-name",
            Self::LastName => "last-name",
            Self::FullName => "full-name",
            Self::PhoneNumber => "phone-number",
            Self::Address => "address",
            Self::PassportNumber => "passport-number",
            Self::PassportCountry => "passport-country",
            Self::PassportExpiration => "passport-expiration",
            Self::Nationality => "nationality",
            Self::VisaNumber => "visa-number",
            Self::DateOfBirth => "date-of-birth",
            Self::PlaceOfBirth => "place-of-birth",
            Self::Gender => "gender",
            Self::IdentityCardNumber => "identity-card-number",
            Self::Eppn => "eppn",
            Self::IssueDateOfTheVisa => "issue-date-of-the-visa",
            Self::PrimaryResidence => "primary-residence",
            Self::CountryOfResidence => "country-of-residence",
            Self::SpecialServiceRequest => "special-service-request",
            Self::FrequentTravellerNumber => "frequent-traveller-number",
            Self::FrequentFlyerNumber => "frequent-flyer-number",
            Self::PassengerNameRecordLocatorNumber => "passenger-name-record-locator-number",
            Self::RedressNumber => "redress-number",
            Self::TravelDetails => "travel-details",
            Self::PlacePortOfClearance => "place-port-of-clearance",
            Self::PlacePortOfOnwardForeignDestination => "place-port-of-onward-foreign-destination",
            Self::PlacePortOfOriginalEmbarkation => "place-port-of-original-embarkation",
            Self::TargetMachine => "target-machine",
            Self::TargetOrg => "target-org",
            Self::TargetLocation => "target-location",
            Self::FacebookId => "facebook-id",
            Self::TwitterId => "twitter-id",
            Self::GithubUsername => "github-username",
            Self::TelegramId => "telegram-id",
            Self::DiscordId => "discord-id",
            Self::WhoisCreationDate => "whois-creation-date",
            Self::WhoisModificationDate => "whois-modification-date",
            Self::WhoisExpiryDate => "whois-expiry-date",
            Self::WhoisRegistrantPhone => "whois-registrant-phone",
            Self::WhoisRegistrantOrg => "whois-registrant-org",
            Self::WhoisRegistrar => "whois-registrar",
            Self::GithubRepository => "github-repository",
            Self::GithubOrganisation => "github-organisation",
            Self::AndroidPackageName => "android-package-name",
            Self::IosBundleId => "ios-bundle-id",
            Self::MobileApplicationId => "mobile-application-id",
            Self::ChromeExtensionId => "chrome-extension-id",
            Self::X509FingerprintMd5 => "x509-fingerprint-md5",
            Self::X509FingerprintSha1 => "x509-fingerprint-sha1",
            Self::X509FingerprintSha256 => "x509-fingerprint-sha256",
            Self::SshFingerprint => "ssh-fingerprint",
            Self::HasshMd5 => "hassh-md5",
            Self::HasshServerMd5 => "hasshserver-md5",
            Self::Ja3FingerprintMd5 => "ja3-fingerprint-md5",
            Self::JarmFingerprint => "jarm-fingerprint",
            Self::FaviconMmh3 => "favicon-mmh3",
            Self::PgpKeyId => "pgp-key-id",
            Self::PgpPublicKey => "pgp-public-key",
            Self::PgpPrivateKey => "pgp-private-key",
            Self::SshAuthorizedKeys => "ssh-authorized-keys",
            Self::Cpe => "cpe",
            Self::Cve => "cve",
            Self::Cvss => "cvss",
            Self::GitCommitId => "git-commit-id",
            Self::ProcessName => "process-name",
            Self::ProcessState => "process-state",
            Self::ServiceName => "service-name",
            Self::WindowsScheduledTask => "windows-scheduled-task",
            Self::WindowsServiceName => "windows-service-name",
            Self::WindowsServiceDisplayname => "windows-service-displayname",
            Self::CampaignId => "campaign-id",
            Self::CampaignName => "campaign-name",
            Self::AzureApplicationId => "azure-application-id",
            Self::ThreatActor => "threat-actor",
            Self::CcNumber => "cc-number",
            Self::PaymentDetails => "payment-details",
            Self::DnsSoaEmail => "dns-soa-email",
            Self::Anonymised => "anonymised",
            Self::Yara => "yara",
            Self::Sigma => "sigma",
            Self::Snort => "snort",
            Self::Suricata => "suricata",
            Self::Hex => "hex",
            Self::Counter => "counter",
            Self::Datetime => "datetime",
            Self::Link => "link",
            Self::Gene => "gene",
            Self::KustoQuery => "kusto-query",
            Self::Comment => "comment",
            Self::Text => "text",
            Self::Attachment => "attachment",
            Self::Other => "other",
        }
    }

    pub fn from_str(s: &str) -> Result<Self, ValidationError> {
        match s {
            "ip-dst" => Ok(Self::IpDst),
            "ip-src" => Ok(Self::IpSrc),
            "ip-dst|port" => Ok(Self::IpDstPort),
            "ip-src|port" => Ok(Self::IpSrcPort),
            "domain" => Ok(Self::Domain),
            "domain|ip" => Ok(Self::DomainIp),
            "url" => Ok(Self::Url),
            "uri" => Ok(Self::Uri),
            "hostname" => Ok(Self::Hostname),
            "port" => Ok(Self::Port),
            "hostname|port" => Ok(Self::HostnamePort),
            "asn" => Ok(Self::Asn),
            "AS" => Ok(Self::AS),
            "mac-address" => Ok(Self::MacAddress),
            "mac-eui-64" => Ok(Self::MacEui64),
            "pattern-in-traffic" => Ok(Self::PatternInTraffic),
            "stix2-pattern" => Ok(Self::Stix2Pattern),
            "jabber-id" => Ok(Self::JabberId),
            "cortex" => Ok(Self::Cortex),
            "boolean" => Ok(Self::Boolean),
            "float" => Ok(Self::Float),
            "integer" => Ok(Self::Integer),
            "user-agent" => Ok(Self::UserAgent),
            "http-method" => Ok(Self::HttpMethod),
            "community-id" => Ok(Self::CommunityId),
            "cookie" => Ok(Self::Cookie),
            "onion-address" => Ok(Self::OnionAddress),
            "bro" => Ok(Self::Bro),
            "zeek" => Ok(Self::Zeek),
            "md5" => Ok(Self::Md5),
            "sha1" => Ok(Self::Sha1),
            "sha224" => Ok(Self::Sha224),
            "sha256" => Ok(Self::Sha256),
            "sha384" => Ok(Self::Sha384),
            "sha512" => Ok(Self::Sha512),
            "sha512/224" => Ok(Self::Sha512_224),
            "sha512/256" => Ok(Self::Sha512_256),
            "sha3-224" => Ok(Self::Sha3_224),
            "sha3-256" => Ok(Self::Sha3_256),
            "sha3-384" => Ok(Self::Sha3_384),
            "sha3-512" => Ok(Self::Sha3_512),
            "ssdeep" => Ok(Self::Ssdeep),
            "imphash" => Ok(Self::Imphash),
            "impfuzzy" => Ok(Self::Impfuzzy),
            "pehash" => Ok(Self::Pehash),
            "cdhash" => Ok(Self::Cdhash),
            "thash" => Ok(Self::Thash),
            "tlsh" => Ok(Self::Tlsh),
            "telfhash" => Ok(Self::Telfhash),
            "authentihash" => Ok(Self::Authentihash),
            "vhash" => Ok(Self::Vhash),
            "dom-hash" => Ok(Self::DomHash),
            "filename" => Ok(Self::Filename),
            "filename-pattern" => Ok(Self::FilenamePattern),
            "filename|md5" => Ok(Self::FilenameMd5),
            "filename|sha1" => Ok(Self::FilenameSha1),
            "filename|sha224" => Ok(Self::FilenameSha224),
            "filename|sha256" => Ok(Self::FilenameSha256),
            "filename|sha384" => Ok(Self::FilenameSha384),
            "filename|sha512" => Ok(Self::FilenameSha512),
            "filename|sha512/224" => Ok(Self::FilenameSha512_224),
            "filename|sha512/256" => Ok(Self::FilenameSha512_256),
            "filename|sha3-224" => Ok(Self::FilenameSha3_224),
            "filename|sha3-256" => Ok(Self::FilenameSha3_256),
            "filename|sha3-384" => Ok(Self::FilenameSha3_384),
            "filename|sha3-512" => Ok(Self::FilenameSha3_512),
            "filename|authentihash" => Ok(Self::FilenameAuthentihash),
            "filename|impfuzzy" => Ok(Self::FilenameImpfuzzy),
            "filename|imphash" => Ok(Self::FilenameImphash),
            "filename|pehash" => Ok(Self::FilenamePehash),
            "filename|ssdeep" => Ok(Self::FilenameSsdeep),
            "filename|tlsh" => Ok(Self::FilenameTlsh),
            "filename|vhash" => Ok(Self::FilenameVhash),
            "size-in-bytes" => Ok(Self::SizeInBytes),
            "mime-type" => Ok(Self::MimeType),
            "pattern-in-file" => Ok(Self::PatternInFile),
            "pattern-in-memory" => Ok(Self::PatternInMemory),
            "pdb" => Ok(Self::Pdb),
            "email" => Ok(Self::Email),
            "email-dst" => Ok(Self::EmailDst),
            "email-dst-display-name" => Ok(Self::EmailDstDisplayName),
            "email-src" => Ok(Self::EmailSrc),
            "email-src-display-name" => Ok(Self::EmailSrcDisplayName),
            "email-subject" => Ok(Self::EmailSubject),
            "email-reply-to" => Ok(Self::EmailReplyTo),
            "email-x-mailer" => Ok(Self::EmailXMailer),
            "email-mime-boundary" => Ok(Self::EmailMimeBoundary),
            "email-thread-index" => Ok(Self::EmailThreadIndex),
            "email-attachment" => Ok(Self::EmailAttachment),
            "email-body" => Ok(Self::EmailBody),
            "email-header" => Ok(Self::EmailHeader),
            "email-message-id" => Ok(Self::EmailMessageId),
            "dkim" => Ok(Self::Dkim),
            "dkim-signature" => Ok(Self::DkimSignature),
            "malware-sample" => Ok(Self::MalwareSample),
            "malware-type" => Ok(Self::MalwareType),
            "malware-alias" => Ok(Self::MalwareAlias),
            "mutex" => Ok(Self::Mutex),
            "named-pipe" => Ok(Self::NamedPipe),
            "named pipe" => Ok(Self::NamedPipe),
            "registry-key" => Ok(Self::RegistryKey),
            "regkey" => Ok(Self::RegKey),
            "regvalue" => Ok(Self::RegValue),
            "regkey|value" => Ok(Self::RegKeyValue),
            "vulnerability" => Ok(Self::Vulnerability),
            "weakness" => Ok(Self::Weakness),
            "btc" => Ok(Self::Btc),
            "dash" => Ok(Self::Dash),
            "xmr" => Ok(Self::Xmr),
            "iban" => Ok(Self::Iban),
            "bic" => Ok(Self::Bic),
            "bank-account-number" => Ok(Self::BankAccountNumber),
            "bank-account-nr" => Ok(Self::BankAccountNr),
            "aba-rtn" => Ok(Self::AbaRtn),
            "bin" => Ok(Self::Bin),
            "prtn" => Ok(Self::Prtn),
            "target-user" => Ok(Self::TargetUser),
            "target-email" => Ok(Self::TargetEmail),
            "target-external" => Ok(Self::TargetExternal),
            "whois-registrant-name" => Ok(Self::WhoisRegistrantName),
            "whois-registrant-email" => Ok(Self::WhoisRegistrantEmail),
            "first-name" => Ok(Self::FirstName),
            "middle-name" => Ok(Self::MiddleName),
            "last-name" => Ok(Self::LastName),
            "full-name" => Ok(Self::FullName),
            "phone-number" => Ok(Self::PhoneNumber),
            "address" => Ok(Self::Address),
            "passport-number" => Ok(Self::PassportNumber),
            "passport-country" => Ok(Self::PassportCountry),
            "passport-expiration" => Ok(Self::PassportExpiration),
            "nationality" => Ok(Self::Nationality),
            "visa-number" => Ok(Self::VisaNumber),
            "date-of-birth" => Ok(Self::DateOfBirth),
            "place-of-birth" => Ok(Self::PlaceOfBirth),
            "gender" => Ok(Self::Gender),
            "identity-card-number" => Ok(Self::IdentityCardNumber),
            "eppn" => Ok(Self::Eppn),
            "issue-date-of-the-visa" => Ok(Self::IssueDateOfTheVisa),
            "primary-residence" => Ok(Self::PrimaryResidence),
            "country-of-residence" => Ok(Self::CountryOfResidence),
            "special-service-request" => Ok(Self::SpecialServiceRequest),
            "frequent-traveller-number" => Ok(Self::FrequentTravellerNumber),
            "frequent-flyer-number" => Ok(Self::FrequentFlyerNumber),
            "passenger-name-record-locator-number" => Ok(Self::PassengerNameRecordLocatorNumber),
            "redress-number" => Ok(Self::RedressNumber),
            "travel-details" => Ok(Self::TravelDetails),
            "place-port-of-clearance" => Ok(Self::PlacePortOfClearance),
            "place-port-of-onward-foreign-destination" => Ok(Self::PlacePortOfOnwardForeignDestination),
            "place-port-of-original-embarkation" => Ok(Self::PlacePortOfOriginalEmbarkation),
            "target-machine" => Ok(Self::TargetMachine),
            "target-org" => Ok(Self::TargetOrg),
            "target-location" => Ok(Self::TargetLocation),
            "facebook-id" => Ok(Self::FacebookId),
            "twitter-id" => Ok(Self::TwitterId),
            "github-username" => Ok(Self::GithubUsername),
            "telegram-id" => Ok(Self::TelegramId),
            "discord-id" => Ok(Self::DiscordId),
            "whois-creation-date" => Ok(Self::WhoisCreationDate),
            "whois-modification-date" => Ok(Self::WhoisModificationDate),
            "whois-expiry-date" => Ok(Self::WhoisExpiryDate),
            "whois-registrant-phone" => Ok(Self::WhoisRegistrantPhone),
            "whois-registrant-org" => Ok(Self::WhoisRegistrantOrg),
            "whois-registrar" => Ok(Self::WhoisRegistrar),
            "github-repository" => Ok(Self::GithubRepository),
            "github-organisation" => Ok(Self::GithubOrganisation),
            "android-package-name" => Ok(Self::AndroidPackageName),
            "ios-bundle-id" => Ok(Self::IosBundleId),
            "mobile-application-id" => Ok(Self::MobileApplicationId),
            "chrome-extension-id" => Ok(Self::ChromeExtensionId),
            "x509-fingerprint-md5" => Ok(Self::X509FingerprintMd5),
            "x509-fingerprint-sha1" => Ok(Self::X509FingerprintSha1),
            "x509-fingerprint-sha256" => Ok(Self::X509FingerprintSha256),
            "ssh-fingerprint" => Ok(Self::SshFingerprint),
            "hassh-md5" => Ok(Self::HasshMd5),
            "hasshserver-md5" => Ok(Self::HasshServerMd5),
            "ja3-fingerprint-md5" => Ok(Self::Ja3FingerprintMd5),
            "jarm-fingerprint" => Ok(Self::JarmFingerprint),
            "favicon-mmh3" => Ok(Self::FaviconMmh3),
            "pgp-key-id" => Ok(Self::PgpKeyId),
            "pgp-public-key" => Ok(Self::PgpPublicKey),
            "pgp-private-key" => Ok(Self::PgpPrivateKey),
            "ssh-authorized-keys" => Ok(Self::SshAuthorizedKeys),
            "cpe" => Ok(Self::Cpe),
            "cve" => Ok(Self::Cve),
            "cvss" => Ok(Self::Cvss),
            "git-commit-id" => Ok(Self::GitCommitId),
            "process-name" => Ok(Self::ProcessName),
            "process-state" => Ok(Self::ProcessState),
            "service-name" => Ok(Self::ServiceName),
            "windows-scheduled-task" => Ok(Self::WindowsScheduledTask),
            "windows-service-name" => Ok(Self::WindowsServiceName),
            "windows-service-displayname" => Ok(Self::WindowsServiceDisplayname),
            "campaign-id" => Ok(Self::CampaignId),
            "campaign-name" => Ok(Self::CampaignName),
            "azure-application-id" => Ok(Self::AzureApplicationId),
            "threat-actor" => Ok(Self::ThreatActor),
            "cc-number" => Ok(Self::CcNumber),
            "payment-details" => Ok(Self::PaymentDetails),
            "dns-soa-email" => Ok(Self::DnsSoaEmail),
            "anonymised" => Ok(Self::Anonymised),
            "yara" => Ok(Self::Yara),
            "sigma" => Ok(Self::Sigma),
            "snort" => Ok(Self::Snort),
            "suricata" => Ok(Self::Suricata),
            "hex" => Ok(Self::Hex),
            "counter" => Ok(Self::Counter),
            "datetime" => Ok(Self::Datetime),
            "link" => Ok(Self::Link),
            "gene" => Ok(Self::Gene),
            "kusto-query" => Ok(Self::KustoQuery),
            "comment" => Ok(Self::Comment),
            "text" => Ok(Self::Text),
            "attachment" => Ok(Self::Attachment),
            "other" => Ok(Self::Other),
            _ => Err(ValidationError::InvalidAttributeType(s.to_string())),
        }
    }

    pub fn category(&self) -> &'static str {
        match self {
            Self::IpDst | Self::IpSrc | Self::IpDstPort | Self::IpSrcPort | Self::Domain |
            Self::DomainIp | Self::Url | Self::Uri | Self::Hostname | Self::Port | Self::HostnamePort |
            Self::Asn | Self::AS | Self::UserAgent | Self::HttpMethod | Self::MacAddress | Self::MacEui64 |
            Self::PatternInTraffic | Self::Stix2Pattern | Self::JabberId | Self::Cortex |
            Self::Boolean | Self::Float | Self::Integer | Self::CommunityId | Self::Cookie |
            Self::OnionAddress | Self::Bro | Self::Zeek => "Network activity",
            
            Self::Md5 | Self::Sha1 | Self::Sha224 | Self::Sha256 | Self::Sha384 | Self::Sha512 |
            Self::Sha512_224 | Self::Sha512_256 | Self::Sha3_224 |
            Self::Sha3_256 | Self::Sha3_384 | Self::Sha3_512 | Self::Ssdeep |
            Self::Imphash | Self::Impfuzzy | Self::Pehash | Self::Cdhash | Self::Thash | Self::Tlsh |
            Self::Telfhash | Self::Authentihash | Self::Vhash | Self::DomHash |
            Self::Filename | Self::FilenamePattern | Self::FilenameMd5 | Self::FilenameSha1 | Self::FilenameSha224 |
            Self::FilenameSha256 | Self::FilenameSha384 | Self::FilenameSha512 |
            Self::FilenameSha512_224 | Self::FilenameSha512_256 | Self::FilenameSha3_224 |
            Self::FilenameSha3_256 | Self::FilenameSha3_384 | Self::FilenameSha3_512 |
            Self::FilenameAuthentihash | Self::FilenameImpfuzzy | Self::FilenameImphash |
            Self::FilenamePehash | Self::FilenameSsdeep | Self::FilenameTlsh | Self::FilenameVhash |
            Self::SizeInBytes | Self::MimeType | Self::PatternInFile | Self::PatternInMemory | Self::Pdb => "Payload delivery",
            
            Self::Email | Self::EmailDst | Self::EmailDstDisplayName | Self::EmailSrc | Self::EmailSrcDisplayName |
            Self::EmailSubject | Self::EmailAttachment | Self::EmailBody | Self::EmailHeader |
            Self::EmailMessageId | Self::EmailReplyTo | Self::EmailXMailer | Self::EmailMimeBoundary |
            Self::EmailThreadIndex | Self::Dkim | Self::DkimSignature => "Payload delivery",
            
            Self::MalwareSample | Self::MalwareType | Self::MalwareAlias | Self::Mutex |
            Self::NamedPipe | Self::RegistryKey | Self::RegKey | Self::RegValue | Self::RegKeyValue => "Antivirus detection",
            
            Self::Vulnerability | Self::Weakness => "External analysis",
            
            Self::Btc | Self::Dash | Self::Xmr | Self::Iban | Self::Bic |
            Self::BankAccountNumber | Self::BankAccountNr | Self::AbaRtn | Self::Bin | Self::Prtn => "Financial fraud",
            
            Self::TargetUser | Self::TargetEmail | Self::TargetExternal |
            Self::WhoisRegistrantName | Self::WhoisRegistrantEmail |
            Self::FirstName | Self::MiddleName | Self::LastName | Self::FullName | Self::PhoneNumber | Self::Address |
            Self::PassportNumber | Self::PassportCountry | Self::PassportExpiration | Self::Nationality |
            Self::VisaNumber | Self::DateOfBirth | Self::PlaceOfBirth | Self::Gender |
            Self::IdentityCardNumber | Self::Eppn | Self::IssueDateOfTheVisa | Self::PrimaryResidence |
            Self::CountryOfResidence | Self::SpecialServiceRequest | Self::FrequentTravellerNumber |
            Self::FrequentFlyerNumber | Self::PassengerNameRecordLocatorNumber | Self::RedressNumber |
            Self::TravelDetails | Self::PlacePortOfClearance | Self::PlacePortOfOnwardForeignDestination |
            Self::PlacePortOfOriginalEmbarkation |
            Self::TargetMachine | Self::TargetOrg | Self::TargetLocation => "Targeting data",

            Self::FacebookId | Self::TwitterId | Self::GithubUsername | 
            Self::TelegramId | Self::DiscordId | Self::GithubRepository |
            Self::GithubOrganisation => "Social network",

            Self::WhoisCreationDate | Self::WhoisModificationDate | Self::WhoisExpiryDate |
            Self::WhoisRegistrantPhone | Self::WhoisRegistrantOrg | Self::WhoisRegistrar | Self::DnsSoaEmail => "Network activity",

            Self::AndroidPackageName | Self::IosBundleId | Self::MobileApplicationId |
            Self::ChromeExtensionId => "Payload delivery",

            Self::X509FingerprintMd5 | Self::X509FingerprintSha1 | Self::X509FingerprintSha256 |
            Self::SshFingerprint | Self::HasshMd5 | Self::HasshServerMd5 | Self::Ja3FingerprintMd5 |
            Self::JarmFingerprint | Self::FaviconMmh3 |
            Self::PgpKeyId | Self::PgpPublicKey | Self::PgpPrivateKey | Self::SshAuthorizedKeys => "Artifacts",

            Self::Cpe | Self::Cve | Self::Cvss => "External analysis",

            Self::GitCommitId | Self::ProcessName | Self::ProcessState | Self::ServiceName |
            Self::WindowsScheduledTask | Self::WindowsServiceName | Self::WindowsServiceDisplayname => "System information",

            Self::CcNumber | Self::PaymentDetails => "Financial fraud",

            Self::Anonymised | Self::Hex | Self::Counter | Self::Datetime |
            Self::Link | Self::Gene | Self::KustoQuery => "Other",

            Self::Yara | Self::Sigma | Self::Snort | Self::Suricata => "Antivirus detection",

            Self::CampaignId | Self::CampaignName => "Attribution",

            Self::ThreatActor => "Attribution",

            Self::AzureApplicationId => "External analysis",

            Self::Comment | Self::Text | Self::Attachment | Self::Other => "Other",
        }
    }

    pub fn validate_value(&self, value: &str) -> Result<(), ValidationError> {
        match self {
            Self::IpDst | Self::IpSrc => validators::validate_ip(value),
            Self::MacAddress | Self::MacEui64 => validators::validate_mac(value),
            Self::Domain | Self::Hostname => validators::validate_domain(value),
            Self::Url => validators::validate_url(value),
            Self::Port => {
                let port: u16 = value.parse().map_err(|_| ValidationError::InvalidPort)?;
                if port == 0 { return Err(ValidationError::InvalidPort); }
                Ok(())
            },
            Self::Md5 => validators::validate_md5(value),
            Self::Sha1 => validators::validate_sha1(value),
            Self::Sha224 => validators::validate_sha224(value),
            Self::Sha256 => validators::validate_sha256(value),
            Self::Sha384 => validators::validate_sha384(value),
            Self::Sha512 => validators::validate_sha512(value),
            Self::Sha512_224 => validators::validate_sha224(value),
            Self::Sha512_256 => validators::validate_sha256(value),
            Self::EmailDst | Self::EmailSrc | Self::EmailReplyTo | Self::DnsSoaEmail => validators::validate_email(value),
            Self::IpDstPort | Self::IpSrcPort | Self::HostnamePort => {
                let parts: Vec<&str> = value.split('|').collect();
                if parts.len() != 2 { return Err(ValidationError::InvalidCompositeFormat); }
                if self == &Self::HostnamePort {
                    validators::validate_domain(parts[0])?;
                } else {
                    validators::validate_ip(parts[0])?;
                }
                let port: u16 = parts[1].parse().map_err(|_| ValidationError::InvalidPort)?;
                if port == 0 { return Err(ValidationError::InvalidPort); }
                Ok(())
            }
            Self::FilenameMd5 | Self::FilenameSha1 | Self::FilenameSha256 => {
                let parts: Vec<&str> = value.split('|').collect();
                if parts.len() != 2 { return Err(ValidationError::InvalidCompositeFormat); }
                match self {
                    Self::FilenameMd5 => validators::validate_md5(parts[1])?,
                    Self::FilenameSha1 => validators::validate_sha1(parts[1])?,
                    Self::FilenameSha256 => validators::validate_sha256(parts[1])?,
                    _ => {}
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub fn default_to_ids(&self) -> bool {
        match self {
            Self::Vulnerability | Self::Weakness | Self::Comment | Self::Text | Self::Other |
            Self::MalwareAlias | Self::TargetUser | Self::TargetExternal |
            Self::FacebookId | Self::TwitterId | Self::GithubUsername | 
            Self::TelegramId | Self::DiscordId | Self::Attachment |
            Self::Anonymised | Self::PaymentDetails | Self::Cvss |
            Self::GithubRepository | Self::GithubOrganisation |
            Self::Boolean | Self::Float | Self::Counter | Self::Datetime |
            Self::Link | Self::Gene | Self::KustoQuery | Self::Hex |
            Self::Nationality | Self::Gender | Self::Cortex => false,
            _ => true,
        }
    }
}
