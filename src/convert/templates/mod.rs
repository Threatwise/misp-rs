pub mod asn;
pub mod email;
pub mod file;
pub mod http;
pub mod network;
pub mod process;
pub mod registry;
pub mod url;
pub mod x509;
pub mod ip_port;
pub mod whois;
pub mod mutex;
pub mod user_account;
pub mod software;
pub mod vulnerability;
pub mod geolocation;
pub mod artifact;
pub mod lnk;
pub mod credential;
pub mod cryptocurrency;
pub mod victim;
pub mod threat_actor;
pub mod malware;
pub mod pipe;
pub mod pe;
pub mod elf;
pub mod account;
pub mod identity;
pub mod storage;
pub mod mobile;
pub mod social_media;
pub mod analysis;
pub mod script;
pub mod device;
pub mod financial;
pub mod forensics;
pub mod intelligence;
pub mod cloud;
pub mod infrastructure;
pub mod media;
pub mod communication;
pub mod tracking;

use crate::models::object::Object;
use stix_rs::StixObjectEnum;

pub trait ObjectTemplate: Send + Sync {
    fn name(&self) -> &'static str;
    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum>;
    fn from_stix(&self, stix: &StixObjectEnum) -> Option<Object>;
}

pub fn get_templates() -> Vec<Box<dyn ObjectTemplate>> {
    vec![
        Box::new(asn::AsnTemplate),
        Box::new(email::EmailTemplate),
        Box::new(file::FileTemplate),
        Box::new(http::HttpRequestTemplate),
        Box::new(http::CookieTemplate),
        Box::new(http::HttpResponseTemplate),
        Box::new(network::NetworkConnectionTemplate),
        Box::new(network::DomainIpTemplate),
        Box::new(network::AsTemplate),
        Box::new(network::NetflowTemplate),
        Box::new(network::PassiveDnsTemplate),
        Box::new(process::ProcessTemplate),
        Box::new(registry::RegistryKeyTemplate),
        Box::new(url::UrlTemplate),
        Box::new(x509::X509Template),
        Box::new(ip_port::IpPortTemplate),
        Box::new(whois::WhoisTemplate),
        Box::new(mutex::MutexTemplate),
        Box::new(user_account::UserAccountTemplate),
        Box::new(software::SoftwareTemplate),
        Box::new(vulnerability::VulnerabilityTemplate),
        Box::new(geolocation::GeolocationTemplate),
        Box::new(artifact::ArtifactTemplate),
        Box::new(artifact::PcapTemplate),
        Box::new(lnk::LnkTemplate),
        Box::new(credential::CredentialTemplate),
        Box::new(cryptocurrency::CryptocurrencyTemplate),
        Box::new(victim::VictimTemplate),
        Box::new(threat_actor::ThreatActorTemplate),
        Box::new(malware::MalwareTemplate),
        Box::new(pipe::PipeTemplate),
        Box::new(pe::PeTemplate),
        Box::new(elf::ElfTemplate),
        Box::new(account::FacebookAccountTemplate),
        Box::new(account::TwitterAccountTemplate),
        Box::new(account::TelegramAccountTemplate),
        Box::new(account::GithubUserTemplate),
        Box::new(identity::OrganizationTemplate),
        Box::new(identity::PersonTemplate),
        Box::new(identity::EmployeeTemplate),
        Box::new(storage::DirectoryTemplate),
        Box::new(mobile::AndroidAppTemplate),
        Box::new(mobile::IosAppTemplate),
        Box::new(social_media::SocialMediaUserTemplate),
        Box::new(analysis::SandboxReportTemplate),
        Box::new(analysis::ForensicsAnalysisTemplate),
        Box::new(script::ScriptTemplate),
        Box::new(script::ShellCommandsTemplate),
        Box::new(device::DeviceTemplate),
        Box::new(device::PhoneTemplate),
        Box::new(network::SuricataTemplate),
        Box::new(network::Fail2banTemplate),
        Box::new(network::HasshMd5Template),
        Box::new(network::Ja3Template),
        Box::new(network::JarmTemplate),
        Box::new(financial::BankAccountTemplate),
        Box::new(financial::BtcTransactionTemplate),
        Box::new(financial::BtcWalletTemplate),
        Box::new(financial::TransactionTemplate),
        Box::new(financial::CoinAddressTemplate),
        Box::new(forensics::ForensicCaseTemplate),
        Box::new(forensics::ForensicEvidenceTemplate),
        Box::new(forensics::LegalEntityTemplate),
        Box::new(forensics::PassiveSshTemplate),
        Box::new(forensics::PcapMetadataTemplate),
        Box::new(forensics::PeSectionTemplate),
        Box::new(forensics::RegexpTemplate),
        Box::new(forensics::RtirTemplate),
        Box::new(intelligence::IntelligenceReportTemplate),
        Box::new(intelligence::InternalReferenceTemplate),
        Box::new(intelligence::IocTemplate),
        Box::new(intelligence::NewsAgencyTemplate),
        Box::new(intelligence::NewsMediaTemplate),
        Box::new(intelligence::ReportTemplate),
        Box::new(intelligence::YaraTemplate),
        Box::new(cloud::AisInfoTemplate),
        Box::new(cloud::AmazonS3BucketTemplate),
        Box::new(cloud::AwsEc2InstanceTemplate),
        Box::new(cloud::DockerContainerTemplate),
        Box::new(cloud::MicroblogTemplate),
        Box::new(infrastructure::AilLeakTemplate),
        Box::new(infrastructure::AttackStepTemplate),
        Box::new(infrastructure::AuthenticationFailureReportTemplate),
        Box::new(infrastructure::AvSignatureTemplate),
        Box::new(infrastructure::BgpRankingTemplate),
        Box::new(infrastructure::CapAlertTemplate),
        Box::new(infrastructure::CapInfoTemplate),
        Box::new(infrastructure::CapResourceTemplate),
        Box::new(media::DocumentTemplate),
        Box::new(media::FaviconTemplate),
        Box::new(media::ImageTemplate),
        Box::new(communication::CowrieTemplate),
        Box::new(communication::DdosTemplate),
        Box::new(communication::ShortMessageServiceTemplate),
        Box::new(communication::Ss7AttackTemplate),
        Box::new(communication::DomainCrawledTemplate),
        Box::new(communication::NetworkSocketTemplate),
        Box::new(tracking::PostalAddressTemplate),
        Box::new(tracking::RealEstateTemplate),
        Box::new(tracking::TrackingIdTemplate),
        Box::new(malware::SbSignatureTemplate),
        Box::new(malware::VirusTotalReportTemplate),
        Box::new(identity::TargetSystemTemplate),
    ]
}
