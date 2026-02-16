use crate::models::object::Object;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;

pub struct AisInfoTemplate;
impl ObjectTemplate for AisInfoTemplate {
    fn name(&self) -> &'static str { "ais-info" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct AmazonS3BucketTemplate;
impl ObjectTemplate for AmazonS3BucketTemplate {
    fn name(&self) -> &'static str { "amazon-s3-bucket" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct AwsEc2InstanceTemplate;
impl ObjectTemplate for AwsEc2InstanceTemplate {
    fn name(&self) -> &'static str { "aws-ec2-instance" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct DockerContainerTemplate;
impl ObjectTemplate for DockerContainerTemplate {
    fn name(&self) -> &'static str { "docker-container" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct MicroblogTemplate;
impl ObjectTemplate for MicroblogTemplate {
    fn name(&self) -> &'static str { "microblog" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}
