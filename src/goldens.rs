//! Test access to `tests/goldens.json`, the values recorded from the Python
//! OnlyKey packages (see `tests/record_python_goldens.py`).

use crate::protocol::Report;
use crate::transport::fake::Step;
use serde_json::Value;

pub fn load() -> Value {
    serde_json::from_str(include_str!("../tests/goldens.json")).unwrap()
}

pub fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("a hex string")).unwrap()
}

pub fn reports(value: &Value) -> Vec<Report> {
    value
        .as_array()
        .expect("a list of reports")
        .iter()
        .map(|r| bytes(r).try_into().expect("a 64-byte report"))
        .collect()
}

/// The reports a recorded request wrote, as the steps a fake device expects.
pub fn writes(value: &Value) -> Vec<Step> {
    reports(value).into_iter().map(Step::ExpectWrite).collect()
}

pub fn digits(value: &Value) -> [u8; 3] {
    let list = value.as_array().expect("three digits");
    assert_eq!(list.len(), 3);
    std::array::from_fn(|i| list[i].as_u64().unwrap() as u8)
}
