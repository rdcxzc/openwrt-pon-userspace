// SPDX-License-Identifier: GPL-2.0-only

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;

use aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use cmac::{Cmac, Mac};
use md5::{Digest, Md5};

use super::config::{fixed_width, fixed_width_right, OamConfig};
use crate::wire::{Reader, Writer};

const INFO_TYPE_ORGANIZATION_SPECIFIC: u8 = 0xfe;
const HUAWEI_OUI: [u8; 3] = [0xbc, 0x61, 0x4e];
const HUAWEI_BRANCH: u8 = 0xe7;

const OPCODE_GET_REQUEST: u8 = 0x01;
const OPCODE_GET_RESPONSE: u8 = 0x02;
const OPCODE_SET_REQUEST: u8 = 0x03;
const OPCODE_SET_RESPONSE: u8 = 0x04;
const OPCODE_AUTHENTICATION: u8 = 0x05;

const AUTH_REQUEST: u8 = 0x01;
const AUTH_RESPONSE: u8 = 0x02;
const AUTH_SUCCESS: u8 = 0x03;
const AUTH_FAILURE: u8 = 0x04;
const AUTH_TYPE_LOID_PASSWORD: u8 = 0x01;
const AUTH_TYPE_NAK: u8 = 0x02;
const HUAWEI_AUTH_RESPONSE_FRAME_LEN: usize = 88;
const OAM_FRAME_HEADER_LEN: usize = 18;
const ORGANIZATION_HEADER_LEN: usize = 4;

const OBJECT_BRANCH_V1: u8 = 0x36;
const OBJECT_BRANCH_V2: u8 = 0x37;
const OBJECT_LEAF_PORT: u16 = 0x0001;
const STANDARD_ATTRIBUTE: u8 = 0x07;
const STANDARD_ACTION: u8 = 0x09;
const EXTENDED_ATTRIBUTE: u8 = 0xc7;
const EXTENDED_ACTION: u8 = 0xc9;

const LEAF_ONU_SN: u16 = 0x0001;
const LEAF_FIRMWARE_VERSION: u16 = 0x0002;
const LEAF_CHIPSET_ID: u16 = 0x0003;
const LEAF_ONU_CAPABILITIES_1: u16 = 0x0004;
const LEAF_ONU_AUTH_INFO: u16 = 0x0005;
const LEAF_ONU_CAPABILITIES_2: u16 = 0x0007;
const LEAF_ONU_CAPABILITIES_3: u16 = 0x000c;
const LEAF_VLAN: u16 = 0x0021;

/// Legacy CTC profile/VLAN attributes provisioned by Huawei OLTs before service
/// is enabled. The stock agent has no state for them; acknowledge them so the
/// provisioning sequence can finish.
const LEGACY_PROFILE_LEAVES: &[u16] = &[
    0x0011, 0x0012, 0x0013, 0x0014, 0x0015, 0x0016, 0x0017, 0x0018, 0x0031, 0x0032, 0x0033,
];

const SET_OK: u8 = 0x80;
const BAD_PARAMETERS: u8 = 0x86;
const NO_RESOURCE: u8 = 0x87;

const MAX_VLAN_OBJECTS: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DiscoveryState {
    PassiveWait,
    Offered,
    Operational,
}

#[derive(Clone, Copy, Debug)]
struct Object {
    branch: u8,
    leaf: u16,
    index: u32,
    encoded_len: usize,
}

#[derive(Clone, Debug)]
struct VlanConfiguration {
    object_index: u32,
    mode: u8,
    raw: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub discovery_state: &'static str,
    pub selected_version: Option<u8>,
    pub authentication: &'static str,
    pub authentication_failure: Option<u8>,
    pub get_requests: u64,
    pub set_requests: u64,
    pub unsupported_requests: u64,
    pub vlan_object: Option<u32>,
    pub vlan_mode: Option<u8>,
    pub vlan_ids: Vec<u16>,
}

#[derive(Debug)]
pub struct OrgOutcome {
    pub response: Option<Vec<u8>>,
    pub events: Vec<String>,
}

struct VariableOutcome {
    response: Vec<u8>,
    events: Vec<String>,
}

pub struct CtcSession {
    state: DiscoveryState,
    selected_version: Option<u8>,
    authentication: &'static str,
    authentication_failure: Option<u8>,
    get_requests: u64,
    set_requests: u64,
    unsupported_requests: u64,
    vlan: BTreeMap<u32, VlanConfiguration>,
    vlan_last: Option<u32>,
    huawei_olt_random: Option<[u8; 48]>,
    huawei_onu_random: Option<[u8; 48]>,
    huawei_auth_result: Option<[u8; 16]>,
}

impl CtcSession {
    pub fn new() -> Self {
        Self {
            state: DiscoveryState::PassiveWait,
            selected_version: None,
            authentication: "not-requested",
            authentication_failure: None,
            get_requests: 0,
            set_requests: 0,
            unsupported_requests: 0,
            vlan: BTreeMap::new(),
            vlan_last: None,
            huawei_olt_random: None,
            huawei_onu_random: None,
            huawei_auth_result: None,
        }
    }

    pub fn handle_information_tlv(
        &mut self,
        tlv: &[u8],
        config: &OamConfig,
    ) -> Result<Option<Vec<u8>>, &'static str> {
        if tlv.len() < 7 || tlv[0] != INFO_TYPE_ORGANIZATION_SPECIFIC {
            return Err("CTC information TLV is truncated");
        }
        let length = tlv[1] as usize;
        if length < 7 || length > tlv.len() || (length - 7) % 4 != 0 {
            return Err("CTC information TLV has an invalid length");
        }

        if length > 7 {
            self.state = DiscoveryState::Offered;
            self.selected_version = None;
            let mut response = Writer::with_capacity(7 + config.ctc_versions.len() * 4);
            response.u8(INFO_TYPE_ORGANIZATION_SPECIFIC);
            response.u8((7 + config.ctc_versions.len() * 4) as u8);
            response.bytes(&config.ctc_oui);
            response.u8(1);
            response.u8(0);
            for version in &config.ctc_versions {
                response.bytes(&config.ctc_oui);
                response.u8(*version);
            }
            return Ok(Some(response.into_vec()));
        }

        if self.state == DiscoveryState::Offered
            && tlv[5] == 1
            && config.ctc_versions.contains(&tlv[6])
        {
            self.state = DiscoveryState::Operational;
            self.selected_version = Some(tlv[6]);
            return Ok(Some(vec![
                INFO_TYPE_ORGANIZATION_SPECIFIC,
                7,
                config.ctc_oui[0],
                config.ctc_oui[1],
                config.ctc_oui[2],
                1,
                tlv[6],
            ]));
        }

        if self.state == DiscoveryState::Operational && Some(tlv[6]) == self.selected_version {
            return Ok(Some(vec![
                INFO_TYPE_ORGANIZATION_SPECIFIC,
                7,
                config.ctc_oui[0],
                config.ctc_oui[1],
                config.ctc_oui[2],
                1,
                tlv[6],
            ]));
        }

        self.state = DiscoveryState::PassiveWait;
        self.selected_version = None;
        Ok(Some(vec![
            INFO_TYPE_ORGANIZATION_SPECIFIC,
            7,
            config.ctc_oui[0],
            config.ctc_oui[1],
            config.ctc_oui[2],
            0,
            tlv[6],
        ]))
    }

    pub fn handle_organization_pdu(
        &mut self,
        payload: &[u8],
        config: &OamConfig,
        source_mac: [u8; 6],
    ) -> Result<OrgOutcome, &'static str> {
        if payload.len() < 4 {
            return Err("CTC organization PDU is truncated");
        }
        let huawei_oui = payload[..3] == HUAWEI_OUI && config.huawei_compat;
        if huawei_oui && payload.len() >= 6 && payload[4] == HUAWEI_BRANCH && payload[5] == 0 {
            return self.handle_huawei_pdu(&payload[3..], config, source_mac);
        }
        if huawei_oui
            && payload[3] == OPCODE_SET_REQUEST
            && payload.len() >= 6
            && matches!(payload[4], OBJECT_BRANCH_V1 | OBJECT_BRANCH_V2)
        {
            return self.handle_huawei_object_set(&payload[4..]);
        }
        if !huawei_oui && payload[..3] != config.ctc_oui {
            if !config.huawei_compat || payload[..3] != [0x00, 0x0f, 0x3e] {
                return Err("CTC organization PDU has an unexpected OUI");
            }
            let ext = payload[3];
            let data = &payload[4..];
            let resp_ext = match ext {
                0x01 => 0x02,
                0x03 => 0x04,
                _ => {
                    self.unsupported_requests += 1;
                    return Ok(OrgOutcome {
                        response: None,
                        events: vec![format!("private OUI ext=0x{ext:02x} ignored")],
                    });
                }
            };
            let mut response = payload[..3].to_vec();
            response.push(resp_ext);
            if data.len() >= 3 {
                response.extend_from_slice(&data[..3]);
            }
            return Ok(OrgOutcome {
                response: Some(response),
                events: vec![format!("private OUI ext=0x{ext:02x} answered 0x{resp_ext:02x}")],
            });
        }
        if self.state != DiscoveryState::Operational {
            return Err("CTC organization PDU arrived before version negotiation");
        }
        let response_oui = if huawei_oui {
            HUAWEI_OUI
        } else {
            config.ctc_oui
        };

        match payload[3] {
            OPCODE_AUTHENTICATION => self.handle_authentication(&payload[4..], config),
            OPCODE_GET_REQUEST => {
                self.get_requests += 1;
                let outcome = self.handle_get(&payload[4..], config, source_mac)?;
                Ok(OrgOutcome {
                    response: Some(with_org_header(
                        response_oui,
                        OPCODE_GET_RESPONSE,
                        outcome.response,
                    )),
                    events: outcome.events,
                })
            }
            OPCODE_SET_REQUEST => {
                self.set_requests += 1;
                let outcome = self.handle_set(&payload[4..], config)?;
                Ok(OrgOutcome {
                    response: Some(with_org_header(
                        response_oui,
                        OPCODE_SET_RESPONSE,
                        outcome.response,
                    )),
                    events: outcome.events,
                })
            }
            opcode => {
                self.unsupported_requests += 1;
                Ok(OrgOutcome {
                    response: None,
                    events: vec![format!("CTC opcode=0x{opcode:02x} result=unsupported")],
                })
            }
        }
    }

    fn handle_huawei_object_set(&mut self, data: &[u8]) -> Result<OrgOutcome, &'static str> {
        let object = parse_object(data)?;
        let e7_offset = object.encoded_len;
        if data.len() < e7_offset + 4
            || data[e7_offset] != HUAWEI_BRANCH
            || data[e7_offset + 1] != 0
        {
            return Err("Huawei E7 SET has an invalid object payload");
        }

        let sub = data[e7_offset + 2];
        let mut response = Writer::new();
        encode_object(&mut response, object);
        response.bytes(&[HUAWEI_BRANCH, 0, sub, SET_OK]);
        self.set_requests += 1;

        Ok(OrgOutcome {
            response: Some(with_org_header(
                HUAWEI_OUI,
                OPCODE_SET_RESPONSE,
                response.into_vec(),
            )),
            events: vec![format!(
                "Huawei E7 SET object=0x{:02x}:0x{:04x}:0x{:08x} sub=0x{sub:02x} result=0x{SET_OK:02x}",
                object.branch, object.leaf, object.index
            )],
        })
    }

    fn handle_huawei_pdu(
        &mut self,
        data: &[u8],
        config: &OamConfig,
        source_mac: [u8; 6],
    ) -> Result<OrgOutcome, &'static str> {
        if data.len() < 4 || data[1] != 0xe7 || data[2] != 0x00 {
            self.unsupported_requests += 1;
            return Ok(OrgOutcome {
                response: None,
                events: vec![format!(
                    "Huawei E7 PDU malformed or unsupported raw={}",
                    hex_bytes(data)
                )],
            });
        }

        let opcode = data[0];
        let sub = data[3];
        let mut body = Writer::new();

        match (opcode, sub) {
            (OPCODE_GET_REQUEST, 0x01) => {
                const CAP_01: [u8; 100] = [
                    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
                    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x01, 0x01, 0x01, 0x00, 0x01, 0x01,
                    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x00,
                    0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00,
                    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00,
                    0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
                    0x01, 0x01, 0x01, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00,
                ];
                body.u8(OPCODE_GET_RESPONSE);
                body.bytes(&[0xe7, 0x00, 0x01, 0x64]);
                body.bytes(&CAP_01);
            }
            (OPCODE_GET_REQUEST, 0x02) => {
                let mut ver = [0u8; 68];
                let ver_str = b"V5R021C00S050";
                ver[..ver_str.len()].copy_from_slice(ver_str);

                body.u8(OPCODE_GET_RESPONSE);
                body.bytes(&[0xe7, 0x00, 0x02, ver.len() as u8]);
                body.bytes(&ver);
                body.bytes(&[0x03, 0xe8, 0x05, 0xee]);
            }
            (OPCODE_GET_REQUEST, 0x09) => {
                body.u8(OPCODE_GET_RESPONSE);
                body.bytes(&[0xe7, 0x00, 0x09, 0x02, 0x01, 0x00]);
            }
            (OPCODE_SET_REQUEST, 0x51) => {
                body.u8(OPCODE_SET_RESPONSE);
                body.bytes(&[0xe7, 0x00, 0x51, NO_RESOURCE]);
            }
            (OPCODE_SET_REQUEST, 0x40) => {
                if data.len() < 54 || data[4] != 49 || data[5] != 1 {
                    body.u8(OPCODE_SET_RESPONSE);
                    body.bytes(&[0xe7, 0x00, 0x40, BAD_PARAMETERS]);
                } else {
                    let mut challenge = [0u8; 48];
                    challenge.copy_from_slice(&data[6..54]);
                    self.huawei_olt_random = Some(challenge);
                    self.huawei_onu_random = None;
                    self.huawei_auth_result = None;
                    body.u8(OPCODE_SET_RESPONSE);
                    body.bytes(&[0xe7, 0x00, 0x40, SET_OK]);
                }
            }
            (OPCODE_SET_REQUEST, sub_leaf) => {
                body.u8(OPCODE_SET_RESPONSE);
                body.bytes(&[0xe7, 0x00, sub_leaf, SET_OK]);
            }
            (OPCODE_GET_REQUEST, 0x11) => {
                body.u8(OPCODE_GET_RESPONSE);
                body.bytes(&[0xe7, 0x00, 0x11, 0x01, 0x01]);
            }
            (OPCODE_GET_REQUEST, 0x13) => {
                let mut version = [0u8; 25];
                version[..7].copy_from_slice(b"1.3.0.0");
                body.u8(OPCODE_GET_RESPONSE);
                body.bytes(&[0xe7, 0x00, 0x13, version.len() as u8]);
                body.bytes(&version);
            }
            (OPCODE_GET_REQUEST, 0x14) => {
                const BOARD_INFO: [u8; 37] = [
                    0x03, 0x03, 0x63, 0x1e, 0x06, b'H', b'W', b'-', b'B', b'O', b'B', b'-', b'0',
                    b'0', b'1', b'9', 0x20, 0x20, 0x20, 0x20, 0x20, 0x3a, 0x12, 0x00, 0x0c, 0x00,
                    0x00, 0xaf, 0xc8, 0x8c, 0x1b, 0x8d, 0xab, 0x75, 0xcf, 0xff, 0xff,
                ];
                body.u8(OPCODE_GET_RESPONSE);
                body.bytes(&[0xe7, 0x00, 0x14, BOARD_INFO.len() as u8]);
                body.bytes(&BOARD_INFO);
            }
            (OPCODE_GET_REQUEST, 0x41) => {
                let onu_random = self.huawei_onu_random(config, source_mac)?;
                body.u8(OPCODE_GET_RESPONSE);
                body.bytes(&[0xe7, 0x00, 0x41, onu_random.len() as u8]);
                body.bytes(&onu_random);
            }
            (OPCODE_GET_REQUEST, 0x42) => {
                let result = self.huawei_auth_result(config, source_mac)?;
                body.u8(OPCODE_GET_RESPONSE);
                body.bytes(&[0xe7, 0x00, 0x42, result.len() as u8]);
                body.bytes(&result);
            }
            (OPCODE_GET_REQUEST, 0x44) => {
                body.u8(OPCODE_GET_RESPONSE);
                body.bytes(&[0xe7, 0x00, 0x44, 0x01, 0x03]);
            }
            (OPCODE_GET_REQUEST, 0x4d) => {
                let mut val_4d = [0u8; 24];
                val_4d[..6].copy_from_slice(b"COMMON");
                body.u8(OPCODE_GET_RESPONSE);
                body.bytes(&[0xe7, 0x00, 0x4d, val_4d.len() as u8]);
                body.bytes(&val_4d);
            }
            (OPCODE_GET_REQUEST, 0x50) => {
                body.u8(OPCODE_GET_RESPONSE);
                body.bytes(&[0xe7, 0x00, 0x50, 0x04, 0x14, 0x1e, 0x00, 0x01]);
            }
            (OPCODE_GET_REQUEST, 0x54) => {
                const VAL_54: [u8; 34] = [
                    0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x04, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00,
                    0x02, 0x00, 0x00, 0x00, 0x07, 0x00, 0x01, 0x00,
                ];
                body.u8(OPCODE_GET_RESPONSE);
                body.bytes(&[0xe7, 0x00, 0x54, VAL_54.len() as u8]);
                body.bytes(&VAL_54);
            }
            (OPCODE_GET_REQUEST, 0xa1) => {
                body.u8(OPCODE_GET_RESPONSE);
                body.bytes(&[0xe7, 0x00, 0xa1, 0x04, 0x00, 0x00, 0x00, 0x00]);
            }
            (OPCODE_GET_REQUEST, 0xb8) => {
                let product = concat!(
                    "OptiXstar HN8145X6 Asymmetric 10G EPON Terminal ",
                    "(PRX/PRODUCT ID:2150084996QUMA000749)"
                )
                .as_bytes();
                body.u8(OPCODE_GET_RESPONSE);
                body.bytes(&[0xe7, 0x00, 0xb8, (product.len() + 1) as u8, 0x01]);
                body.bytes(&product);
            }
            _ => {
                self.unsupported_requests += 1;
                return Ok(OrgOutcome {
                    response: None,
                    events: vec![format!(
                        "Huawei E7 unhandled op=0x{opcode:02x} sub=0x{sub:02x} raw={}",
                        hex_bytes(data)
                    )],
                });
            }
        }

        let raw = body.into_vec();
        let rsp_opcode = raw[0];
        let rsp_data = raw[1..].to_vec();

        Ok(OrgOutcome {
            response: Some(with_org_header(HUAWEI_OUI, rsp_opcode, rsp_data)),
            events: vec![format!(
                "Huawei E7 handled op=0x{opcode:02x} sub=0x{sub:02x} rsp_op=0x{rsp_opcode:02x}"
            )],
        })
    }

    fn huawei_onu_random(
        &mut self,
        config: &OamConfig,
        source_mac: [u8; 6],
    ) -> Result<[u8; 48], &'static str> {
        if let Some(onu_random) = self.huawei_onu_random {
            return Ok(onu_random);
        }

        let olt_random = self
            .huawei_olt_random
            .ok_or("Huawei authentication challenge is missing")?;
        let mut randomness = [0u8; 33];
        File::open("/dev/urandom")
            .and_then(|mut random| random.read_exact(&mut randomness))
            .map_err(|_| "cannot read Huawei authentication randomness")?;
        let (table, result) =
            huawei_authentication_tables(&olt_random, &randomness, config, source_mac)?;

        self.huawei_onu_random = Some(table);
        self.huawei_auth_result = Some(result);
        Ok(table)
    }

    fn huawei_auth_result(
        &mut self,
        config: &OamConfig,
        source_mac: [u8; 6],
    ) -> Result<[u8; 16], &'static str> {
        if let Some(result) = self.huawei_auth_result {
            return Ok(result);
        }
        self.huawei_onu_random(config, source_mac)?;
        Ok(self
            .huawei_auth_result
            .expect("Huawei ONU random calculation stores the authentication result"))
    }

    pub fn snapshot(&self) -> Snapshot {
        // The scalar fields describe the instance the OLT touched last; the ID list is the
        // union over every provisioned instance.
        let last = self.vlan_last.and_then(|index| self.vlan.get(&index));
        let vlan_ids = self
            .vlan
            .values()
            .flat_map(vlan_ids)
            .collect::<BTreeSet<u16>>()
            .into_iter()
            .collect();
        Snapshot {
            discovery_state: match self.state {
                DiscoveryState::PassiveWait => "passive-wait",
                DiscoveryState::Offered => "version-offered",
                DiscoveryState::Operational => "operational",
            },
            selected_version: self.selected_version,
            authentication: self.authentication,
            authentication_failure: self.authentication_failure,
            get_requests: self.get_requests,
            set_requests: self.set_requests,
            unsupported_requests: self.unsupported_requests,
            vlan_object: last.map(|configuration| configuration.object_index),
            vlan_mode: last.map(|configuration| configuration.mode),
            vlan_ids,
        }
    }

    fn handle_authentication(
        &mut self,
        data: &[u8],
        config: &OamConfig,
    ) -> Result<OrgOutcome, &'static str> {
        if data.len() < 3 {
            return Err("CTC authentication message is truncated");
        }
        let code = data[0];
        let length = u16::from_be_bytes([data[1], data[2]]);

        match code {
            AUTH_REQUEST if length == 1 || length == 0x0101 => {
                let auth_type = if length == 0x0101 {
                    AUTH_TYPE_LOID_PASSWORD
                } else {
                    *data.get(3).ok_or("CTC authentication type is missing")?
                };
                self.authentication = "pending";
                self.authentication_failure = None;

                let mut response = Writer::new();
                response.u8(AUTH_RESPONSE);
                let rsp_mode = if auth_type == AUTH_TYPE_LOID_PASSWORD {
                    response.be16(0x0025);
                    response.u8(AUTH_TYPE_LOID_PASSWORD);
                    response.bytes(&fixed_width_right(&config.loid, 24));
                    response.bytes(&fixed_width(&config.loid_password, 12));
                    // The working HN8145X6 LOID response is an 88-byte OAM
                    // frame. The OLT accepts it and follows with Auth Success.
                    response.resize(
                        HUAWEI_AUTH_RESPONSE_FRAME_LEN
                            - OAM_FRAME_HEADER_LEN
                            - ORGANIZATION_HEADER_LEN,
                        0,
                    );
                    "loid_password"
                } else {
                    response.be16(2);
                    response.u8(AUTH_TYPE_NAK);
                    response.u8(AUTH_TYPE_LOID_PASSWORD);
                    "nak"
                };
                Ok(OrgOutcome {
                    response: Some(with_org_header(
                        config.ctc_oui,
                        OPCODE_AUTHENTICATION,
                        response.into_vec(),
                    )),
                    events: vec![format!(
                        "CTC authentication request code=0x{code:02x} len=0x{length:04x} type={auth_type} rsp={rsp_mode}"
                    )],
                })
            }
            AUTH_SUCCESS => {
                self.authentication = "accepted";
                self.authentication_failure = None;
                Ok(OrgOutcome {
                    response: None,
                    events: vec![format!(
                        "CTC authentication accepted code=0x{code:02x} len=0x{length:04x}"
                    )],
                })
            }
            AUTH_FAILURE => {
                self.authentication = "rejected";
                self.authentication_failure = data.get(3).copied();
                Ok(OrgOutcome {
                    response: None,
                    events: vec![format!(
                        "CTC authentication rejected code=0x{code:02x} len=0x{length:04x} reason={}",
                        self.authentication_failure
                            .map(|value| format!("0x{value:02x}"))
                            .unwrap_or_else(|| "missing".to_owned()),
                    )],
                })
            }
            _ => Err("CTC authentication message has an invalid code or length"),
        }
    }

    fn handle_get(
        &mut self,
        data: &[u8],
        config: &OamConfig,
        source_mac: [u8; 6],
    ) -> Result<VariableOutcome, &'static str> {
        let mut offset = 0;
        let mut object = None;
        let mut object_written = false;
        let mut response = Writer::new();
        let mut events = Vec::new();

        while offset < data.len() {
            let branch = data[offset];
            if branch == 0 {
                break;
            }
            if branch == OBJECT_BRANCH_V1 || branch == OBJECT_BRANCH_V2 {
                let parsed = parse_object(&data[offset..])?;
                offset += parsed.encoded_len;
                object = Some(parsed);
                object_written = false;
                continue;
            }
            if !is_attribute_or_action(branch) || offset + 3 > data.len() {
                return Err("CTC GET request contains an invalid branch");
            }

            let leaf = u16::from_be_bytes([data[offset + 1], data[offset + 2]]);
            let value = self.get_value(branch, leaf, object, config, source_mac);
            if object.is_some() && !object_written {
                encode_object(&mut response, object.expect("object was checked"));
                object_written = true;
            }
            match value {
                Ok(value) => {
                    events.push(format_variable_event(
                        "GET",
                        object,
                        branch,
                        leaf,
                        value.len(),
                        SET_OK,
                        None,
                    ));
                    encode_data_tlv(&mut response, branch, leaf, &value);
                }
                Err(code) => {
                    events.push(format_variable_event(
                        "GET", object, branch, leaf, 0, code, None,
                    ));
                    encode_result_tlv(&mut response, branch, leaf, code);
                }
            }
            offset += 3;
        }
        response.u8(0);
        Ok(VariableOutcome {
            response: response.into_vec(),
            events,
        })
    }

    fn handle_set(&mut self, data: &[u8], config: &OamConfig) -> Result<VariableOutcome, &'static str> {
        let mut offset = 0;
        let mut object = None;
        let mut object_written = false;
        let mut response = Writer::new();
        let mut events = Vec::new();

        while offset < data.len() {
            let branch = data[offset];
            if branch == 0 {
                break;
            }
            if branch == OBJECT_BRANCH_V1 || branch == OBJECT_BRANCH_V2 {
                let parsed = parse_object(&data[offset..])?;
                offset += parsed.encoded_len;
                object = Some(parsed);
                object_written = false;
                continue;
            }
            if !is_attribute_or_action(branch) || offset + 3 > data.len() {
                return Err("CTC SET request contains an invalid branch");
            }

            let leaf = u16::from_be_bytes([data[offset + 1], data[offset + 2]]);
            let (value, consumed) = if branch == EXTENDED_ACTION && leaf == 0x0001 {
                (&[][..], 3)
            } else {
                if offset + 4 > data.len() {
                    return Err("CTC SET value length is missing");
                }
                let width = if data[offset + 3] == 0 {
                    128
                } else {
                    data[offset + 3] as usize
                };
                if offset + 4 + width > data.len() {
                    return Err("CTC SET value is truncated");
                }
                (&data[offset + 4..offset + 4 + width], 4 + width)
            };

            let result = self.set_value(branch, leaf, object, value, config);
            events.push(format_variable_event(
                "SET",
                object,
                branch,
                leaf,
                value.len(),
                result,
                Some(value),
            ));
            if object.is_some() && !object_written {
                encode_object(&mut response, object.expect("object was checked"));
                object_written = true;
            }
            encode_result_tlv(&mut response, branch, leaf, result);
            offset += consumed;
        }
        response.u8(0);
        Ok(VariableOutcome {
            response: response.into_vec(),
            events,
        })
    }

    fn get_value(
        &self,
        branch: u8,
        leaf: u16,
        object: Option<Object>,
        config: &OamConfig,
        source_mac: [u8; 6],
    ) -> Result<Vec<u8>, u8> {
        if branch == STANDARD_ATTRIBUTE && matches!(leaf, 0x0139 | 0x013a) {
            return Ok(vec![0x00, 0x00, 0x00, 0x02]);
        }

        if branch != EXTENDED_ATTRIBUTE {
            return Err(BAD_PARAMETERS);
        }

        match leaf {
            LEAF_ONU_SN if object.is_none() => {
                if let Some(payload) = &config.ctc_sn_payload {
                    return Ok(payload.clone());
                }
                if let Some(block) = config.identity_block.as_ref() {
                    return Ok(block.to_vec());
                }
                if !config.huawei_compat {
                    return Ok(config.onu_serial(source_mac).to_vec());
                }
                // Huawei CTC OLTs expect the 54-byte identity block:
                // SN(8) MAC(6) pad(2) HW(6) pad(3) SW(13) pad(2) region(14).
                let mut value = Vec::with_capacity(54);
                value.extend_from_slice(&config.onu_serial(source_mac));
                value.extend_from_slice(&source_mac);
                value.extend_from_slice(&[0, 0]);
                value.extend_from_slice(&fixed_width(&config.hardware_version, 6));
                value.extend_from_slice(&[0, 0, 0]);
                value.extend_from_slice(&fixed_width(&config.software_version, 13));
                value.extend_from_slice(&[0, 0]);
                value.extend_from_slice(&fixed_width(&config.region_code, 14));
                Ok(value)
            }
            LEAF_FIRMWARE_VERSION if object.is_none() => {
                if let Some(payload) = &config.ctc_fw_payload {
                    Ok(payload.clone())
                } else if config.huawei_compat || config.firmware_version.is_empty() {
                    Ok(vec![0x00, 0x01])
                } else {
                    Ok(config.firmware_version.iter().copied().take(127).collect())
                }
            }
            LEAF_CHIPSET_ID if object.is_none() => Ok(config
                .ctc_chipset_payload
                .unwrap_or(config.chipset_id)
                .to_vec()),
            LEAF_ONU_AUTH_INFO if object.is_none() => {
                if let Some(payload) = &config.ctc_auth_info {
                    Ok(payload.clone())
                } else if config.huawei_compat {
                    Ok(config.auth_info.to_vec())
                } else {
                    Err(NO_RESOURCE)
                }
            }
            LEAF_ONU_CAPABILITIES_1 if object.is_none() => {
                let mut value = vec![0; 26];
                value[0] = 0x01;
                value[1] = config.ge_ports;
                for port in 0..config.ge_ports.min(64) {
                    value[2 + 7 - (port as usize / 8)] |= 1 << (port % 8);
                }
                value[21] = 8;
                value[22] = 8;
                value[23] = 8;
                value[24] = 8;
                Ok(value)
            }
            LEAF_ONU_CAPABILITIES_2 if object.is_none() => {
                if let Some(payload) = &config.ctc_cap2_payload {
                    Ok(payload.clone())
                } else if config.huawei_compat {
                    Ok(vec![
                        0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00,
                        0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x07, 0x00, 0x01, 0x00,
                    ])
                } else {
                    // HGU profile with one LLID, one PON port, and one GE UNI class.
                    let mut value = Vec::with_capacity(15);
                    value.extend_from_slice(&1u32.to_be_bytes());
                    value.extend_from_slice(&[0, 0, 1, 0, 1]);
                    value.extend_from_slice(&0u32.to_be_bytes());
                    value.extend_from_slice(&(config.ge_ports as u16).to_be_bytes());
                    Ok(value)
                }
            }
            LEAF_ONU_CAPABILITIES_3 if object.is_none() => {
                if config.huawei_compat {
                    Ok(vec![0x01, 0x02, 0x01])
                } else {
                    Ok(vec![0, 0, 1])
                }
            }
            0x0046 if object.is_none() => Ok(vec![
                0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
                0x00, 0x10, 0x00, 0x00, 0x00, 0x11,
            ]),
            LEAF_VLAN => {
                let object = object.ok_or(BAD_PARAMETERS)?;
                if object.leaf != OBJECT_LEAF_PORT {
                    return Err(BAD_PARAMETERS);
                }
                // The HGU reports transparent mode and publishes received Set rules for netifd.
                Ok(vec![0])
            }
            _ => Err(BAD_PARAMETERS),
        }
    }

    fn set_value(
        &mut self,
        branch: u8,
        leaf: u16,
        object: Option<Object>,
        value: &[u8],
        config: &OamConfig,
    ) -> u8 {
        if branch == EXTENDED_ATTRIBUTE && leaf == LEAF_VLAN {
            let object = match object {
                Some(object) if object.leaf == OBJECT_LEAF_PORT => object,
                _ => {
                    self.unsupported_requests += 1;
                    return BAD_PARAMETERS;
                }
            };
            let mode = match value.first().copied() {
                Some(mode @ 0..=4) => mode,
                _ => return BAD_PARAMETERS,
            };
            // The HGU data path preserves OLT-provisioned tags for Linux VLAN and netifd policy.
            if !self.vlan.contains_key(&object.index) && self.vlan.len() >= MAX_VLAN_OBJECTS {
                return NO_RESOURCE;
            }
            self.vlan.insert(
                object.index,
                VlanConfiguration {
                    object_index: object.index,
                    mode,
                    raw: value.to_vec(),
                },
            );
            self.vlan_last = Some(object.index);
            return SET_OK;
        }

        if config.huawei_compat {
            if branch == EXTENDED_ATTRIBUTE && LEGACY_PROFILE_LEAVES.contains(&leaf) {
                return SET_OK;
            }
            if matches!(
                (branch, leaf),
                (
                    EXTENDED_ATTRIBUTE,
                    0x0014 | 0x0017 | 0x0042 | 0x0043 | 0x0045 | 0x0081 | 0x00a4 | 0x00b1,
                ) | (EXTENDED_ACTION, 0x0048)
                    | (STANDARD_ATTRIBUTE, 0x013a)
                    | (HUAWEI_BRANCH, _)
            ) {
                return SET_OK;
            }
        }

        self.unsupported_requests += 1;
        BAD_PARAMETERS
    }
}

fn huawei_authentication_tables(
    olt_random: &[u8; 48],
    randomness: &[u8; 33],
    config: &OamConfig,
    source_mac: [u8; 6],
) -> Result<([u8; 48], [u8; 16]), &'static str> {
    let down_key = huawei_ecb_key(2, source_mac);
    let mut first_block = [0u8; 16];
    first_block.copy_from_slice(&olt_random[..16]);
    aes_ecb_block(&down_key, &mut first_block, true);

    let source = first_block[14];
    let huawei_olt = first_block[4..6] == [0x00, 0x83]
        && first_block[6..8] == [0x00, 0x00]
        && first_block[10..14] == *b"HWTC";
    let psk_source = if huawei_olt && matches!(source, 1..=3) {
        source
    } else {
        3
    };

    let mut table = [0u8; 48];
    table[..2].copy_from_slice(&first_block[..2]);
    table[2] = 0x21;
    table[3] = 0x0b;
    table[4] = 1;
    table[9] = 5;
    table[10] = if huawei_olt && matches!(source, 1..=3) {
        0
    } else {
        3
    };
    table[11..15].copy_from_slice(b"HWTC");
    table[15..].copy_from_slice(randomness);

    let up_key = huawei_ecb_key(1, source_mac);
    for block in table.chunks_exact_mut(16) {
        aes_ecb_block(&up_key, block.try_into().expect("AES block width"), false);
    }

    let psk = huawei_psk(psk_source, config, source_mac);
    let mut hmac =
        <Cmac<Aes128> as Mac>::new_from_slice(&psk).expect("AES-CMAC accepts a 16-byte key");
    hmac.update(&[1]);
    hmac.update(olt_random);
    hmac.update(&table);
    hmac.update(&[0u8; 8]);
    Ok((table, hmac.finalize().into_bytes().into()))
}

fn huawei_ecb_key(source: u8, source_mac: [u8; 6]) -> [u8; 16] {
    let suffix = if source == 2 {
        [0x88, 0x77]
    } else {
        [0x55, 0x66]
    };
    let mut material = Vec::with_capacity(24);
    material.extend_from_slice(b"HWOLT");
    for byte in source_mac {
        material.extend_from_slice(format!("{byte:02X}").as_bytes());
    }
    material.extend_from_slice(b"HWONT");
    material.extend_from_slice(&suffix);

    let digest = Md5::digest(&material);
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest);
    key
}

fn huawei_psk(source: u8, config: &OamConfig, source_mac: [u8; 6]) -> [u8; 16] {
    let value = match source {
        1 => &source_mac[..],
        2 if !config.loid.is_empty() => config.loid.as_slice(),
        2 if !config.loid_password.is_empty() => config.loid_password.as_slice(),
        3 if !config.loid_password.is_empty() => config.loid_password.as_slice(),
        3 if !config.loid.is_empty() => config.loid.as_slice(),
        _ => &source_mac[..],
    };
    let mut key = [0x55u8; 16];
    let copied = value.len().min(key.len());
    key[16 - copied..].copy_from_slice(&value[value.len() - copied..]);
    key
}

fn aes_ecb_block(key: &[u8; 16], block: &mut [u8; 16], decrypt: bool) {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let block = GenericArray::from_mut_slice(block);
    if decrypt {
        cipher.decrypt_block(block);
    } else {
        cipher.encrypt_block(block);
    }
}

fn with_org_header(oui: [u8; 3], opcode: u8, data: Vec<u8>) -> Vec<u8> {
    let mut payload = Writer::with_capacity(4 + data.len());
    payload.bytes(&oui);
    payload.u8(opcode);
    payload.bytes(&data);
    payload.into_vec()
}

fn parse_object(data: &[u8]) -> Result<Object, &'static str> {
    let mut reader = Reader::new(data);
    let branch = reader.u8().ok_or("CTC object TLV is truncated")?;
    let leaf = reader.be16().ok_or("CTC object TLV is truncated")?;
    match (branch, reader.u8()) {
        (OBJECT_BRANCH_V1, Some(1)) => Ok(Object {
            branch,
            leaf,
            index: reader.u8().ok_or("CTC object TLV is truncated")? as u32,
            encoded_len: reader.offset(),
        }),
        (OBJECT_BRANCH_V2, Some(4)) => Ok(Object {
            branch,
            leaf,
            index: reader.be32().ok_or("CTC object TLV is truncated")?,
            encoded_len: reader.offset(),
        }),
        _ => Err("CTC object TLV has an invalid width or length"),
    }
}

fn encode_object(output: &mut Writer, object: Object) {
    output.u8(object.branch);
    output.be16(object.leaf);
    if object.branch == OBJECT_BRANCH_V1 {
        output.u8(1);
        output.u8(object.index as u8);
    } else {
        output.u8(4);
        output.be32(object.index);
    }
}

fn encode_data_tlv(output: &mut Writer, branch: u8, leaf: u16, value: &[u8]) {
    for chunk in value.chunks(128) {
        output.u8(branch);
        output.be16(leaf);
        output.u8(if chunk.len() == 128 {
            0
        } else {
            chunk.len() as u8
        });
        output.bytes(chunk);
    }
}

fn encode_result_tlv(output: &mut Writer, branch: u8, leaf: u16, result: u8) {
    output.u8(branch);
    output.be16(leaf);
    output.u8(result);
}

fn format_variable_event(
    operation: &str,
    object: Option<Object>,
    branch: u8,
    leaf: u16,
    value_length: usize,
    result: u8,
    value: Option<&[u8]>,
) -> String {
    let object = object
        .map(|object| {
            format!(
                "0x{:02x}:0x{:04x}:0x{:08x}",
                object.branch, object.leaf, object.index
            )
        })
        .unwrap_or_else(|| "global".to_owned());
    let value = value.map(hex_bytes).unwrap_or_default();

    format!(
        "CTC {operation} object={object} branch=0x{branch:02x} leaf=0x{leaf:04x} \
         length={value_length} result=0x{result:02x} value={value}"
    )
}

fn hex_bytes(value: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut output = String::with_capacity(value.len() * 2);
    for byte in value {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn is_attribute_or_action(branch: u8) -> bool {
    matches!(
        branch,
        STANDARD_ATTRIBUTE | STANDARD_ACTION | EXTENDED_ATTRIBUTE | EXTENDED_ACTION
    )
}

fn vlan_ids(configuration: &VlanConfiguration) -> Vec<u16> {
    let mut ids = BTreeSet::new();
    let data = &configuration.raw;
    if data.len() < 5 || configuration.mode == 0 {
        return Vec::new();
    }

    for tag in data[1..].chunks_exact(4) {
        let value = u32::from_be_bytes([tag[0], tag[1], tag[2], tag[3]]);
        ids.insert((value & 0x0fff) as u16);
    }
    ids.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic identity for tests only. Never put production credentials here.
    const TEST_LOID: &[u8] = b"TESTLOID";
    const TEST_LOID_PASSWORD: &[u8] = b"TESTPASS";
    const TEST_SOURCE_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

    #[test]
    fn ctc_discovery_replies_with_the_olt_organization_oui() {
        let mut config = OamConfig::default();
        config.ctc_oui = [0x11, 0x11, 0x11];
        config.ctc_versions = vec![0x21, 0x30];
        let mut session = CtcSession::new();

        let offer = [
            INFO_TYPE_ORGANIZATION_SPECIFIC,
            0x1b,
            0x11,
            0x11,
            0x11,
            0x01,
            0x30,
            0x11,
            0x11,
            0x11,
            0x30,
            0x11,
            0x11,
            0x11,
            0x21,
            0x11,
            0x11,
            0x11,
            0x20,
            0x11,
            0x11,
            0x11,
            0x13,
            0x11,
            0x11,
            0x11,
            0x01,
        ];
        let response = session
            .handle_information_tlv(&offer, &config)
            .unwrap()
            .expect("CTC offer response");
        assert_eq!(
            response,
            [
                INFO_TYPE_ORGANIZATION_SPECIFIC,
                0x0f,
                0x11,
                0x11,
                0x11,
                0x01,
                0x00,
                0x11,
                0x11,
                0x11,
                0x21,
                0x11,
                0x11,
                0x11,
                0x30,
            ]
        );

        let selection = [
            INFO_TYPE_ORGANIZATION_SPECIFIC,
            0x07,
            0x11,
            0x11,
            0x11,
            0x01,
            0x21,
        ];
        session.handle_information_tlv(&selection, &config).unwrap();
        let snapshot = session.snapshot();
        assert_eq!(snapshot.discovery_state, "operational");
        assert_eq!(snapshot.selected_version, Some(0x21));
    }

    #[test]
    fn authentication_response_matches_reference_wire_length() {
        let mut config = OamConfig::default();
        config.loid = TEST_LOID.to_vec();
        config.loid_password = TEST_LOID_PASSWORD.to_vec();
        let mut session = CtcSession::new();

        let outcome = session
            .handle_authentication(
                &[AUTH_REQUEST, 0x00, 0x01, AUTH_TYPE_LOID_PASSWORD],
                &config,
            )
            .expect("valid authentication request");
        let response = outcome.response.expect("LOID response");

        assert_eq!(
            response.len() + OAM_FRAME_HEADER_LEN,
            HUAWEI_AUTH_RESPONSE_FRAME_LEN
        );
        assert_eq!(
            &response[..8],
            &[0x11, 0x11, 0x11, 0x05, 0x02, 0x00, 0x25, 0x01]
        );
        assert!(response[8..32].ends_with(TEST_LOID));
        assert_eq!(&response[32..40], TEST_LOID_PASSWORD);
        assert!(response[40..44].iter().all(|byte| *byte == 0));
        assert!(response[44..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn captured_identity_payloads_override_generic_defaults() {
        let mut config = OamConfig::default();
        config.ctc_fw_payload = Some(b"TEST".to_vec());
        config.ctc_chipset_payload = Some([1, 2, 3, 4, 5, 6, 7, 8]);
        let session = CtcSession::new();

        assert_eq!(
            session
                .get_value(
                    EXTENDED_ATTRIBUTE,
                    LEAF_FIRMWARE_VERSION,
                    None,
                    &config,
                    [0; 6],
                )
                .unwrap(),
            b"TEST"
        );
        assert_eq!(
            session
                .get_value(EXTENDED_ATTRIBUTE, LEAF_CHIPSET_ID, None, &config, [0; 6],)
                .unwrap(),
            [1, 2, 3, 4, 5, 6, 7, 8]
        );
    }

    #[test]
    fn captured_huawei_queries_return_hn8145x6_values() {
        let mut session = CtcSession::new();
        let config = OamConfig::default();
        let outcome = session
            .handle_huawei_pdu(
                &[OPCODE_GET_REQUEST, 0xe7, 0x00, 0x50],
                &config,
                TEST_SOURCE_MAC,
            )
            .unwrap();
        let response = outcome.response.expect("Huawei 0x50 response");
        assert_eq!(
            &response[4..],
            &[0xe7, 0x00, 0x50, 0x04, 0x14, 0x1e, 0x00, 0x01]
        );

        let outcome = session
            .handle_huawei_pdu(
                &[OPCODE_GET_REQUEST, 0xe7, 0x00, 0xb8],
                &config,
                TEST_SOURCE_MAC,
            )
            .unwrap();
        let response = outcome.response.expect("Huawei 0xb8 response");
        assert_eq!(&response[4..8], &[0xe7, 0x00, 0xb8, 86]);
        assert_eq!(response[7], 86);
        assert_eq!(response[8], 0x01);
        assert!(response[9..].starts_with(b"OptiXstar HN8145X6 Asymmetric 10G EPON Terminal"));
        assert_eq!(response.last(), Some(&b')'));
    }

    #[test]
    fn huawei_authentication_matches_synthetic_reference_exchange() {
        let mut config = OamConfig::default();
        config.loid = TEST_LOID.to_vec();
        config.loid_password = TEST_LOID_PASSWORD.to_vec();
        let source_mac = TEST_SOURCE_MAC;
        let mut olt_random = [0u8; 48];
        let mut randomness = [0u8; 33];
        for (index, byte) in olt_random.iter_mut().enumerate() {
            *byte = index as u8;
        }
        for (index, byte) in randomness.iter_mut().enumerate() {
            *byte = 0x80 + index as u8;
        }
        let (onu_random, result) =
            huawei_authentication_tables(&olt_random, &randomness, &config, source_mac).unwrap();

        assert_eq!(
            onu_random,
            [
                0x56, 0xd5, 0x6f, 0x48, 0x7c, 0x48, 0x18, 0x76, 0x66, 0xc1, 0x3d, 0x3f, 0x58, 0x80,
                0x69, 0xa3, 0xa5, 0xec, 0x02, 0xf5, 0x48, 0xfe, 0x9e, 0x00, 0x20, 0x6a, 0x29, 0xeb,
                0xd9, 0x04, 0xcb, 0xea, 0x68, 0x45, 0x1d, 0x66, 0x70, 0x5f, 0x95, 0xf7, 0xca, 0xda,
                0x38, 0xde, 0x57, 0xe3, 0x39, 0x72,
            ]
        );
        assert_eq!(
            result,
            [
                0x72, 0x28, 0x2d, 0xc8, 0x15, 0xec, 0xb9, 0xc2, 0x58, 0x8a, 0x89, 0x46, 0xc4, 0xdb,
                0xbf, 0xb4,
            ]
        );
    }

    #[test]
    fn vlan_set_records_object_leaf_result_and_value() {
        let mut session = CtcSession::new();
        let request = [
            OBJECT_BRANCH_V1,
            0x00,
            0x01,
            0x01,
            0x01,
            EXTENDED_ATTRIBUTE,
            0x00,
            0x21,
            0x05,
            0x01,
            0x00,
            0x00,
            0x00,
            0x64,
            0x00,
        ];

        let outcome = session
            .handle_set(&request, &OamConfig::default())
            .expect("valid VLAN SET");

        assert_eq!(outcome.events.len(), 1);
        assert_eq!(
            outcome.events[0],
            "CTC SET object=0x36:0x0001:0x00000001 branch=0xc7 leaf=0x0021 \
             length=5 result=0x80 value=0100000064"
        );
        assert_eq!(session.snapshot().vlan_ids, vec![100]);
    }

    /// Builds a CTC VLAN Set for branch V1 with a single tagged rule, the form the OLT uses.
    fn vlan_set(index: u8, mode: u8, tag: u16) -> Vec<u8> {
        vec![
            OBJECT_BRANCH_V1,
            0x00,
            0x01,
            0x01,
            index,
            EXTENDED_ATTRIBUTE,
            0x00,
            0x21,
            0x05,
            mode,
            0x81,
            0x00,
            (tag >> 8) as u8,
            tag as u8,
        ]
    }

    #[test]
    fn vlan_sets_keep_every_object_instance() {
        let mut session = CtcSession::new();

        for (index, tag) in [(1u8, 140u16), (2, 4092), (3, 4092)] {
            let request = vlan_set(index, 1, tag);
            session.handle_set(&request, &OamConfig::default()).expect("valid VLAN SET");
        }

        let snapshot = session.snapshot();
        assert_eq!(snapshot.vlan_ids, vec![140, 4092]);
        assert_eq!(snapshot.vlan_object, Some(3));
        assert_eq!(snapshot.vlan_mode, Some(1));
    }

    #[test]
    fn repeated_set_replaces_one_instance_only() {
        let mut session = CtcSession::new();
        session.handle_set(&vlan_set(1, 1, 140), &OamConfig::default()).expect("first SET");
        session.handle_set(&vlan_set(2, 1, 4092), &OamConfig::default()).expect("second SET");
        session.handle_set(&vlan_set(1, 1, 130), &OamConfig::default()).expect("re-SET of instance 1");

        let snapshot = session.snapshot();
        assert_eq!(snapshot.vlan_ids, vec![130, 4092]);
    }

    #[test]
    fn transparent_instance_publishes_no_ids() {
        let mut session = CtcSession::new();
        session.handle_set(&vlan_set(1, 1, 140), &OamConfig::default()).expect("tagged SET");
        session.handle_set(&vlan_set(2, 0, 140), &OamConfig::default()).expect("transparent SET");

        let snapshot = session.snapshot();
        assert_eq!(snapshot.vlan_ids, vec![140]);
        assert_eq!(snapshot.vlan_mode, Some(0));
    }

    #[test]
    fn unsupported_set_records_the_exact_leaf_and_result() {
        let mut session = CtcSession::new();
        let request = [EXTENDED_ATTRIBUTE, 0x00, 0x22, 0x01, 0x00, 0x00];

        let outcome = session
            .handle_set(&request, &OamConfig::default())
            .expect("well-formed SET");

        assert_eq!(outcome.events.len(), 1);
        assert_eq!(
            outcome.events[0],
            "CTC SET object=global branch=0xc7 leaf=0x0022 length=1 result=0x86 value=00"
        );
        assert_eq!(session.snapshot().unsupported_requests, 1);
    }

    #[test]
    fn legacy_profile_set_is_acknowledged() {
        let mut session = CtcSession::new();
        let request = [
            OBJECT_BRANCH_V1,
            0x00,
            0x01,
            0x01,
            0x01,
            EXTENDED_ATTRIBUTE,
            0x00,
            0x12,
            0x01,
            0x00,
        ];

        let mut config = OamConfig::default();
        config.huawei_compat = true;
        let outcome = session
            .handle_set(&request, &config)
            .expect("valid legacy SET");

        assert_eq!(outcome.events.len(), 1);
        assert!(outcome.events[0].contains("result=0x80"));
        assert_eq!(session.snapshot().unsupported_requests, 0);
    }

    #[test]
    fn onu_identity_block_is_54_bytes_and_uses_firmware_answer() {
        let mut config = OamConfig::default();
        config.huawei_compat = true;
        config.hardware_version = b"627.A".to_vec();
        config.software_version = b"V3R016C10S135".to_vec();
        config.region_code = b"TEST_REGION_01".to_vec();
        config.active_serial_number = Some(*b"HWTC4D5C");

        let session = CtcSession::new();
        let value = session
            .get_value(
                EXTENDED_ATTRIBUTE,
                LEAF_ONU_SN,
                None,
                &config,
                [0x80, 0xd4, 0xa5, 0x4d, 0x5c, 0x17],
            )
            .expect("identity block");

        assert_eq!(value.len(), 54);
        assert_eq!(&value[..8], b"HWTC4D5C");
        assert_eq!(&value[8..14], &[0x80u8, 0xd4, 0xa5, 0x4d, 0x5c, 0x17]);
        assert_eq!(&value[16..22], b"627.A\x00");
        assert_eq!(&value[25..38], b"V3R016C10S135");
        assert_eq!(&value[40..54], b"TEST_REGION_01");
    }

    #[test]
    fn huawei_object_set_acknowledges_captured_control_requests() {
        let mut session = CtcSession::new();
        session.state = DiscoveryState::Operational;
        let mut config = OamConfig::default();
        config.huawei_compat = true;
        let source_mac = TEST_SOURCE_MAC;
        let requests = [
            (
                vec![
                    0xbc, 0x61, 0x4e, 0x03, 0x36, 0x00, 0x01, 0x01, 0x01, 0xe7, 0x00, 0x06, 0x02,
                ],
                vec![
                    0xbc, 0x61, 0x4e, 0x04, 0x36, 0x00, 0x01, 0x01, 0x01, 0xe7, 0x00, 0x06, 0x80,
                ],
            ),
            (
                vec![
                    0xbc, 0x61, 0x4e, 0x03, 0x36, 0x00, 0x01, 0x01, 0x04, 0xe7, 0x00, 0x48, 0x01,
                    0x01,
                ],
                vec![
                    0xbc, 0x61, 0x4e, 0x04, 0x36, 0x00, 0x01, 0x01, 0x04, 0xe7, 0x00, 0x48, 0x80,
                ],
            ),
        ];

        for (request, expected_response) in requests {
            let outcome = session
                .handle_organization_pdu(&request, &config, source_mac)
                .expect("valid Huawei object SET");
            assert_eq!(outcome.response, Some(expected_response));
        }
        assert_eq!(session.set_requests, 2);
        assert_eq!(session.unsupported_requests, 0);
    }
}
