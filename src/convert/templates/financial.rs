use crate::models::object::Object;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;

pub struct BankAccountTemplate;
impl ObjectTemplate for BankAccountTemplate {
    fn name(&self) -> &'static str { "bank-account" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct BtcTransactionTemplate;
impl ObjectTemplate for BtcTransactionTemplate {
    fn name(&self) -> &'static str { "btc-transaction" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct BtcWalletTemplate;
impl ObjectTemplate for BtcWalletTemplate {
    fn name(&self) -> &'static str { "btc-wallet" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct TransactionTemplate;
impl ObjectTemplate for TransactionTemplate {
    fn name(&self) -> &'static str { "transaction" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct CoinAddressTemplate;
impl ObjectTemplate for CoinAddressTemplate {
    fn name(&self) -> &'static str { "coin-address" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}
