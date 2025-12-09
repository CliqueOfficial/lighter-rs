//! Transfer and withdrawal transaction types

use poseidon_hash::{hash_to_quintic_extension, Goldilocks};
use serde::{Deserialize, Serialize};
use std::convert::TryFrom;

/// Transfer Transaction Request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferTxReq {
    pub to_account_index: i64,
    pub usdc_amount: i64,
    pub fee: i64,
    pub memo: [u8; 32],
}

/// Withdraw Transaction Request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WithdrawTxReq {
    pub usdc_amount: u64,
}

/// Change Public Key Transaction Request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangePubKeyReq {
    pub pub_key: Vec<u8>,
}

/// Update Leverage Transaction Request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateLeverageTxReq {
    pub market_index: u8,
    pub initial_margin_fraction: u16,
    pub margin_mode: u8,
}

/// Update Margin Transaction Request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateMarginTxReq {
    pub market_index: u8,
    pub usdc_amount: i64,
    pub direction: u8,
}

use super::TxInfo;
use crate::constants::*;
use crate::errors::{LighterError, Result};
use crate::types::hash_utils::{push_i64, push_split_u64, push_u32};

/// L2 Transfer Transaction Info
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L2TransferTxInfo {
    pub from_account_index: i64,
    pub api_key_index: u8,
    pub to_account_index: i64,
    pub usdc_amount: i64,
    pub fee: i64,
    pub memo: [u8; 32],
    pub expired_at: i64,
    pub nonce: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(with = "crate::types::orders::base64_serde", default)]
    pub sig: Option<Vec<u8>>,
    #[serde(rename = "L1Sig")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub l1_sig: Option<String>,
    #[serde(skip)]
    pub signed_hash: Option<String>,
}

impl TxInfo for L2TransferTxInfo {
    fn get_tx_type(&self) -> u8 {
        TX_TYPE_L2_TRANSFER
    }

    fn get_tx_info(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    fn get_tx_hash(&self) -> Option<String> {
        self.signed_hash.clone()
    }

    fn validate(&self) -> Result<()> {
        if self.from_account_index < MIN_ACCOUNT_INDEX
            || self.from_account_index > MAX_ACCOUNT_INDEX
        {
            return Err(LighterError::FromAccountIndexTooLow(
                self.from_account_index,
            ));
        }
        if self.to_account_index < MIN_ACCOUNT_INDEX || self.to_account_index > MAX_ACCOUNT_INDEX {
            return Err(LighterError::ToAccountIndexTooLow(self.to_account_index));
        }
        if self.usdc_amount < MIN_TRANSFER_AMOUNT || self.usdc_amount > MAX_TRANSFER_AMOUNT {
            return Err(LighterError::TransferAmountTooLow(self.usdc_amount));
        }
        if self.fee < 0 {
            return Err(LighterError::TransferFeeNegative);
        }
        if self.nonce < MIN_NONCE {
            return Err(LighterError::NonceTooLow(self.nonce));
        }
        Ok(())
    }

    fn hash(&self, lighter_chain_id: u32) -> Result<Vec<u8>> {
        let mut elements = Vec::with_capacity(11);

        push_u32(&mut elements, lighter_chain_id);
        push_u32(&mut elements, TX_TYPE_L2_TRANSFER as u32);
        push_i64(&mut elements, self.nonce);
        push_i64(&mut elements, self.expired_at);

        push_i64(&mut elements, self.from_account_index);
        push_u32(&mut elements, self.api_key_index as u32);
        push_i64(&mut elements, self.to_account_index);

        let amount = self.usdc_amount as u64;
        push_split_u64(&mut elements, amount);

        let fee = self.fee as u64;
        push_split_u64(&mut elements, fee);

        let hash_result = hash_to_quintic_extension(&elements);
        Ok(hash_result.to_bytes_le().to_vec())
    }

    fn message_to_sign(&self) -> Option<String> {
        self.l1_message().ok()
    }
}

impl L2TransferTxInfo {
    pub(crate) fn l1_message(&self) -> Result<String> {
        let memo_hex = hex::encode(self.memo);
        Ok(format!(
            "Transfer\n\nnonce: {}\nfrom: {}\napi key: {}\nto: {}\namount: {}\nfee: {}\nmemo: {}\nOnly sign this message for a trusted client!",
            hex_from_i64(self.nonce, "nonce")?,
            hex_from_i64(self.from_account_index, "from account index")?,
            hex_from_u8(self.api_key_index),
            hex_from_i64(self.to_account_index, "to account index")?,
            hex_from_i64(self.usdc_amount, "amount")?,
            hex_from_i64(self.fee, "fee")?,
            memo_hex,
        ))
    }
}

/// L2 Withdraw Transaction Info
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L2WithdrawTxInfo {
    pub from_account_index: i64,
    pub api_key_index: u8,
    pub usdc_amount: u64,
    pub expired_at: i64,
    pub nonce: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(with = "crate::types::orders::base64_serde", default)]
    pub sig: Option<Vec<u8>>,
    #[serde(skip)]
    pub signed_hash: Option<String>,
}

impl TxInfo for L2WithdrawTxInfo {
    fn get_tx_type(&self) -> u8 {
        TX_TYPE_L2_WITHDRAW
    }

    fn get_tx_info(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    fn get_tx_hash(&self) -> Option<String> {
        self.signed_hash.clone()
    }

    fn validate(&self) -> Result<()> {
        if self.from_account_index < MIN_ACCOUNT_INDEX
            || self.from_account_index > MAX_ACCOUNT_INDEX
        {
            return Err(LighterError::FromAccountIndexTooLow(
                self.from_account_index,
            ));
        }
        if self.usdc_amount < MIN_WITHDRAWAL_AMOUNT || self.usdc_amount > MAX_WITHDRAWAL_AMOUNT {
            return Err(LighterError::WithdrawalAmountTooLow(self.usdc_amount));
        }
        if self.nonce < MIN_NONCE {
            return Err(LighterError::NonceTooLow(self.nonce));
        }
        Ok(())
    }

    fn hash(&self, lighter_chain_id: u32) -> Result<Vec<u8>> {
        let mut elements = Vec::with_capacity(8);

        push_u32(&mut elements, lighter_chain_id);
        push_u32(&mut elements, TX_TYPE_L2_WITHDRAW as u32);
        push_i64(&mut elements, self.nonce);
        push_i64(&mut elements, self.expired_at);

        push_i64(&mut elements, self.from_account_index);
        push_u32(&mut elements, self.api_key_index as u32);
        push_split_u64(&mut elements, self.usdc_amount);

        let hash_result = hash_to_quintic_extension(&elements);
        Ok(hash_result.to_bytes_le().to_vec())
    }
}

/// L2 Change Public Key Transaction Info
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L2ChangePubKeyTxInfo {
    #[serde(rename = "AccountIndex")]
    pub account_index: i64,
    #[serde(rename = "ApiKeyIndex")]
    pub api_key_index: u8,
    #[serde(rename = "PubKey")]
    pub pub_key: Vec<u8>,
    #[serde(rename = "ExpiredAt")]
    pub expired_at: i64,
    #[serde(rename = "Nonce")]
    pub nonce: i64,
    #[serde(rename = "Sig")]
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(with = "crate::types::orders::base64_serde", default)]
    pub sig: Option<Vec<u8>>,
    #[serde(rename = "L1Sig")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub l1_sig: Option<String>,
    #[serde(skip)]
    pub signed_hash: Option<String>,
}

impl TxInfo for L2ChangePubKeyTxInfo {
    fn get_tx_type(&self) -> u8 {
        TX_TYPE_L2_CHANGE_PUB_KEY
    }

    fn get_tx_info(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    fn get_tx_hash(&self) -> Option<String> {
        self.signed_hash.clone()
    }

    fn validate(&self) -> Result<()> {
        if self.account_index < MIN_ACCOUNT_INDEX || self.account_index > MAX_ACCOUNT_INDEX {
            return Err(LighterError::AccountIndexTooLow(self.account_index));
        }
        if self.pub_key.len() != PUBLIC_KEY_LENGTH {
            return Err(LighterError::PubKeyInvalid);
        }
        if self.nonce < MIN_NONCE {
            return Err(LighterError::NonceTooLow(self.nonce));
        }
        Ok(())
    }

    fn hash(&self, lighter_chain_id: u32) -> Result<Vec<u8>> {
        // Field order matches lighter-go implementation
        // See: lighter-go/types/txtypes/change_pub_key.go
        let mut elements = Vec::new();

        // 1. Chain ID
        elements.push(Goldilocks::from(lighter_chain_id as u64));

        // 2. Transaction type
        elements.push(Goldilocks::from(TX_TYPE_L2_CHANGE_PUB_KEY as u64));

        // 3-4. Nonce and ExpiredAt (BEFORE account info!)
        elements.push(Goldilocks::from(self.nonce as u64));
        elements.push(Goldilocks::from(self.expired_at as u64));

        // 5-6. Account info
        elements.push(Goldilocks::from(self.account_index as u64));
        elements.push(Goldilocks::from(self.api_key_index as u64));

        // 7+. Public key as field elements (40 bytes = 5 * u64)
        // Convert from canonical little-endian bytes to field elements
        for chunk in self.pub_key.chunks(8) {
            let mut bytes = [0u8; 8];
            bytes[..chunk.len()].copy_from_slice(chunk);
            elements.push(Goldilocks::from(u64::from_le_bytes(bytes)));
        }

        // Hash using Poseidon2
        let hash_result = hash_to_quintic_extension(&elements);
        Ok(hash_result.to_bytes_le().to_vec())
    }

    fn message_to_sign(&self) -> Option<String> {
        self.l1_message().ok()
    }
}

impl L2ChangePubKeyTxInfo {
    pub(crate) fn l1_message(&self) -> Result<String> {
        Ok(format!(
            "Register Lighter Account\n\npubkey: 0x{}\nnonce: {}\naccount index: {}\napi key index: {}\nOnly sign this message for a trusted client!",
            hex::encode(&self.pub_key),
            hex_from_i64(self.nonce, "nonce")?,
            hex_from_i64(self.account_index, "account index")?,
            hex_from_u8(self.api_key_index),
        ))
    }
}

/// L2 Update Leverage Transaction Info
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L2UpdateLeverageTxInfo {
    pub account_index: i64,
    pub api_key_index: u8,
    pub market_index: u8,
    pub initial_margin_fraction: u16,
    pub expired_at: i64,
    pub nonce: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(with = "crate::types::orders::base64_serde", default)]
    pub sig: Option<Vec<u8>>,
    #[serde(skip)]
    pub signed_hash: Option<String>,
}

impl TxInfo for L2UpdateLeverageTxInfo {
    fn get_tx_type(&self) -> u8 {
        TX_TYPE_L2_UPDATE_LEVERAGE
    }

    fn get_tx_info(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    fn get_tx_hash(&self) -> Option<String> {
        self.signed_hash.clone()
    }

    fn validate(&self) -> Result<()> {
        if self.account_index < MIN_ACCOUNT_INDEX || self.account_index > MAX_ACCOUNT_INDEX {
            return Err(LighterError::AccountIndexTooLow(self.account_index));
        }
        if self.market_index > MAX_MARKET_INDEX {
            return Err(LighterError::MarketIndexTooHigh(self.market_index));
        }
        if self.initial_margin_fraction as i64 > MARGIN_FRACTION_TICK {
            return Err(LighterError::InitialMarginFractionTooHigh(
                self.initial_margin_fraction,
            ));
        }
        if self.nonce < MIN_NONCE {
            return Err(LighterError::NonceTooLow(self.nonce));
        }
        Ok(())
    }

    fn hash(&self, lighter_chain_id: u32) -> Result<Vec<u8>> {
        // Field order follows standard pattern
        let mut elements = Vec::new();

        // 1-2. Chain ID and transaction type
        elements.push(Goldilocks::from(lighter_chain_id as u64));
        elements.push(Goldilocks::from(TX_TYPE_L2_UPDATE_LEVERAGE as u64));

        // 3-4. Nonce and ExpiredAt
        elements.push(Goldilocks::from(self.nonce as u64));
        elements.push(Goldilocks::from(self.expired_at as u64));

        // 5-6. Account info
        elements.push(Goldilocks::from(self.account_index as u64));
        elements.push(Goldilocks::from(self.api_key_index as u64));

        // 7-8. Leverage fields
        elements.push(Goldilocks::from(self.market_index as u64));
        elements.push(Goldilocks::from(self.initial_margin_fraction as u64));

        // Hash using Poseidon2
        let hash_result = hash_to_quintic_extension(&elements);
        Ok(hash_result.to_bytes_le().to_vec())
    }
}

/// L2 Update Margin Transaction Info
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L2UpdateMarginTxInfo {
    pub account_index: i64,
    pub api_key_index: u8,
    pub market_index: u8,
    pub usdc_amount: i64,
    pub direction: u8,
    pub expired_at: i64,
    pub nonce: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(with = "crate::types::orders::base64_serde", default)]
    pub sig: Option<Vec<u8>>,
    #[serde(skip)]
    pub signed_hash: Option<String>,
}

impl TxInfo for L2UpdateMarginTxInfo {
    fn get_tx_type(&self) -> u8 {
        TX_TYPE_L2_UPDATE_MARGIN
    }

    fn get_tx_info(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    fn get_tx_hash(&self) -> Option<String> {
        self.signed_hash.clone()
    }

    fn validate(&self) -> Result<()> {
        if self.account_index < MIN_ACCOUNT_INDEX || self.account_index > MAX_ACCOUNT_INDEX {
            return Err(LighterError::AccountIndexTooLow(self.account_index));
        }
        if self.market_index > MAX_MARKET_INDEX {
            return Err(LighterError::MarketIndexTooHigh(self.market_index));
        }
        if self.direction != MARGIN_REMOVE_FROM_ISOLATED && self.direction != MARGIN_ADD_TO_ISOLATED
        {
            return Err(LighterError::InvalidUpdateMarginDirection);
        }
        if self.nonce < MIN_NONCE {
            return Err(LighterError::NonceTooLow(self.nonce));
        }
        Ok(())
    }

    fn hash(&self, lighter_chain_id: u32) -> Result<Vec<u8>> {
        let mut elements = Vec::with_capacity(10);

        push_u32(&mut elements, lighter_chain_id);
        push_u32(&mut elements, TX_TYPE_L2_UPDATE_MARGIN as u32);
        push_i64(&mut elements, self.nonce);
        push_i64(&mut elements, self.expired_at);

        push_i64(&mut elements, self.account_index);
        push_u32(&mut elements, self.api_key_index as u32);
        push_u32(&mut elements, self.market_index as u32);

        let amount = self.usdc_amount as u64;
        push_split_u64(&mut elements, amount);

        push_u32(&mut elements, self.direction as u32);

        let hash_result = hash_to_quintic_extension(&elements);
        Ok(hash_result.to_bytes_le().to_vec())
    }
}

/// L2 Create Sub Account Transaction Info
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L2CreateSubAccountTxInfo {
    pub account_index: i64,
    pub api_key_index: u8,
    pub expired_at: i64,
    pub nonce: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(with = "crate::types::orders::base64_serde", default)]
    pub sig: Option<Vec<u8>>,
    #[serde(skip)]
    pub signed_hash: Option<String>,
}

impl TxInfo for L2CreateSubAccountTxInfo {
    fn get_tx_type(&self) -> u8 {
        TX_TYPE_L2_CREATE_SUB_ACCOUNT
    }

    fn get_tx_info(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    fn get_tx_hash(&self) -> Option<String> {
        self.signed_hash.clone()
    }

    fn validate(&self) -> Result<()> {
        if self.account_index < MIN_ACCOUNT_INDEX || self.account_index > MAX_ACCOUNT_INDEX {
            return Err(LighterError::AccountIndexTooLow(self.account_index));
        }
        if self.nonce < MIN_NONCE {
            return Err(LighterError::NonceTooLow(self.nonce));
        }
        Ok(())
    }

    fn hash(&self, lighter_chain_id: u32) -> Result<Vec<u8>> {
        let mut elements = Vec::with_capacity(6);

        push_u32(&mut elements, lighter_chain_id);
        push_u32(&mut elements, TX_TYPE_L2_CREATE_SUB_ACCOUNT as u32);
        push_i64(&mut elements, self.nonce);
        push_i64(&mut elements, self.expired_at);
        push_i64(&mut elements, self.account_index);
        push_u32(&mut elements, self.api_key_index as u32);

        let hash_result = hash_to_quintic_extension(&elements);
        Ok(hash_result.to_bytes_le().to_vec())
    }
}

fn hex_from_i64(value: i64, field: &str) -> Result<String> {
    let unsigned = u64::try_from(value).map_err(|_| {
        LighterError::ValidationError(format!(
            "{field} must be non-negative to build the signature body"
        ))
    })?;
    Ok(format_hex_16(unsigned))
}

fn hex_from_u8(value: u8) -> String {
    format_hex_16(value as u64)
}

fn format_hex_16(value: u64) -> String {
    format!("0x{:016x}", value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_transfer_validation_success() {
        let tx_info = L2TransferTxInfo {
            from_account_index: 12345,
            api_key_index: 0,
            to_account_index: 54321,
            usdc_amount: 1000000,
            fee: 1000,
            memo: [0u8; 32],
            expired_at: 1000000,
            nonce: 1,
            sig: None,
            l1_sig: None,
            signed_hash: None,
        };

        assert!(tx_info.validate().is_ok());
        assert_eq!(tx_info.get_tx_type(), TX_TYPE_L2_TRANSFER);
    }

    #[test]
    fn test_transfer_amount_too_low() {
        let tx_info = L2TransferTxInfo {
            from_account_index: 12345,
            api_key_index: 0,
            to_account_index: 54321,
            usdc_amount: 0,
            fee: 1000,
            memo: [0u8; 32],
            expired_at: 1000000,
            nonce: 1,
            sig: None,
            l1_sig: None,
            signed_hash: None,
        };

        let result = tx_info.validate();
        assert!(result.is_err());
    }

    #[test]
    fn test_transfer_negative_fee() {
        let tx_info = L2TransferTxInfo {
            from_account_index: 12345,
            api_key_index: 0,
            to_account_index: 54321,
            usdc_amount: 1000000,
            fee: -1,
            memo: [0u8; 32],
            expired_at: 1000000,
            nonce: 1,
            sig: None,
            l1_sig: None,
            signed_hash: None,
        };

        let result = tx_info.validate();
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            LighterError::TransferFeeNegative
        ));
    }

    #[test]
    fn test_withdraw_validation_success() {
        let tx_info = L2WithdrawTxInfo {
            from_account_index: 12345,
            api_key_index: 0,
            usdc_amount: 1000000,
            expired_at: 1000000,
            nonce: 1,
            sig: None,
            signed_hash: None,
        };

        assert!(tx_info.validate().is_ok());
        assert_eq!(tx_info.get_tx_type(), TX_TYPE_L2_WITHDRAW);
    }

    #[test]
    fn test_change_pub_key_validation_success() {
        let tx_info = L2ChangePubKeyTxInfo {
            account_index: 12345,
            api_key_index: 0,
            pub_key: vec![0u8; 40],
            expired_at: 1000000,
            nonce: 1,
            sig: None,
            l1_sig: None,
            signed_hash: None,
        };

        assert!(tx_info.validate().is_ok());
        assert_eq!(tx_info.get_tx_type(), TX_TYPE_L2_CHANGE_PUB_KEY);
    }

    #[test]
    fn test_change_pub_key_invalid_length() {
        let tx_info = L2ChangePubKeyTxInfo {
            account_index: 12345,
            api_key_index: 0,
            pub_key: vec![0u8; 20],
            expired_at: 1000000,
            nonce: 1,
            sig: None,
            l1_sig: None,
            signed_hash: None,
        };

        let result = tx_info.validate();
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), LighterError::PubKeyInvalid));
    }

    #[test]
    fn test_change_pub_key_serialization_format() {
        let tx_info = L2ChangePubKeyTxInfo {
            account_index: 12345,
            api_key_index: 0,
            pub_key: vec![0u8; 40],
            expired_at: 1000000,
            nonce: 42,
            sig: Some(vec![1, 2, 3]),
            l1_sig: Some("0xdeadbeef".to_string()),
            signed_hash: None,
        };

        let json = serde_json::to_string(&tx_info).unwrap();
        assert!(json.contains("\"AccountIndex\""));
        assert!(json.contains("\"ApiKeyIndex\""));
        assert!(json.contains("\"PubKey\""));
        assert!(json.contains("\"L1Sig\":\"0xdeadbeef\""));
        assert!(json.contains("\"Sig\":\"AQID\""));
    }

    #[test]
    fn test_transfer_sig_serializes_base64() {
        let tx_info = L2TransferTxInfo {
            from_account_index: 1,
            api_key_index: 0,
            to_account_index: 2,
            usdc_amount: 1,
            fee: 0,
            memo: [0u8; 32],
            expired_at: 1000,
            nonce: 7,
            sig: Some(vec![1, 2, 3]),
            l1_sig: None,
            signed_hash: None,
        };

        let json = serde_json::to_string(&tx_info).unwrap();
        assert!(json.contains("\"sig\":\"AQID\""));
    }

    #[test]
    fn test_transfer_l1_message_template() {
        let tx_info = L2TransferTxInfo {
            from_account_index: 1,
            api_key_index: 2,
            to_account_index: 3,
            usdc_amount: 100,
            fee: 4,
            memo: [0x11u8; 32],
            expired_at: 0,
            nonce: 5,
            sig: None,
            l1_sig: None,
            signed_hash: None,
        };

        let message = tx_info.l1_message().unwrap();
        assert_eq!(
            message,
            "Transfer\n\nnonce: 0x0000000000000005\nfrom: 0x0000000000000001\napi key: 0x0000000000000002\nto: 0x0000000000000003\namount: 0x0000000000000064\nfee: 0x0000000000000004\nmemo: 1111111111111111111111111111111111111111111111111111111111111111\nOnly sign this message for a trusted client!"
        );
    }

    #[test]
    fn test_withdraw_sig_serializes_base64() {
        let tx_info = L2WithdrawTxInfo {
            from_account_index: 1,
            api_key_index: 0,
            usdc_amount: 1,
            expired_at: 1000,
            nonce: 7,
            sig: Some(vec![1, 2, 3]),
            signed_hash: None,
        };

        let json = serde_json::to_string(&tx_info).unwrap();
        assert!(json.contains("\"sig\":\"AQID\""));
    }

    #[test]
    fn test_change_pub_key_l1_message_template() {
        let tx_info = L2ChangePubKeyTxInfo {
            account_index: 7,
            api_key_index: 1,
            pub_key: vec![0xaa; 40],
            expired_at: 0,
            nonce: 9,
            sig: None,
            l1_sig: None,
            signed_hash: None,
        };

        let message = tx_info.l1_message().unwrap();
        assert_eq!(
            message,
            "Register Lighter Account\n\npubkey: 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nnonce: 0x0000000000000009\naccount index: 0x0000000000000007\napi key index: 0x0000000000000001\nOnly sign this message for a trusted client!"
        );
    }

    #[test]
    fn test_update_leverage_sig_serializes_base64() {
        let tx_info = L2UpdateLeverageTxInfo {
            account_index: 1,
            api_key_index: 0,
            market_index: 0,
            initial_margin_fraction: 0,
            expired_at: 1000,
            nonce: 7,
            sig: Some(vec![1, 2, 3]),
            signed_hash: None,
        };

        let json = serde_json::to_string(&tx_info).unwrap();
        assert!(json.contains("\"sig\":\"AQID\""));
    }

    #[test]
    fn test_update_margin_sig_serializes_base64() {
        let tx_info = L2UpdateMarginTxInfo {
            account_index: 1,
            api_key_index: 0,
            market_index: 0,
            usdc_amount: 1,
            direction: MARGIN_ADD_TO_ISOLATED,
            expired_at: 1000,
            nonce: 7,
            sig: Some(vec![1, 2, 3]),
            signed_hash: None,
        };

        let json = serde_json::to_string(&tx_info).unwrap();
        assert!(json.contains("\"sig\":\"AQID\""));
    }

    #[test]
    fn test_create_sub_account_sig_serializes_base64() {
        let tx_info = L2CreateSubAccountTxInfo {
            account_index: 1,
            api_key_index: 0,
            expired_at: 1000,
            nonce: 7,
            sig: Some(vec![1, 2, 3]),
            signed_hash: None,
        };

        let json = serde_json::to_string(&tx_info).unwrap();
        assert!(json.contains("\"sig\":\"AQID\""));
    }

    #[test]
    fn test_update_leverage_validation_success() {
        let tx_info = L2UpdateLeverageTxInfo {
            account_index: 12345,
            api_key_index: 0,
            market_index: 0,
            initial_margin_fraction: 5000,
            expired_at: 1000000,
            nonce: 1,
            sig: None,
            signed_hash: None,
        };

        assert!(tx_info.validate().is_ok());
        assert_eq!(tx_info.get_tx_type(), TX_TYPE_L2_UPDATE_LEVERAGE);
    }

    #[test]
    fn test_update_margin_validation_success() {
        let tx_info = L2UpdateMarginTxInfo {
            account_index: 12345,
            api_key_index: 0,
            market_index: 0,
            usdc_amount: 1000000,
            direction: MARGIN_ADD_TO_ISOLATED,
            expired_at: 1000000,
            nonce: 1,
            sig: None,
            signed_hash: None,
        };

        assert!(tx_info.validate().is_ok());
        assert_eq!(tx_info.get_tx_type(), TX_TYPE_L2_UPDATE_MARGIN);
    }

    #[test]
    fn test_update_margin_invalid_direction() {
        let tx_info = L2UpdateMarginTxInfo {
            account_index: 12345,
            api_key_index: 0,
            market_index: 0,
            usdc_amount: 1000000,
            direction: 2,
            expired_at: 1000000,
            nonce: 1,
            sig: None,
            signed_hash: None,
        };

        let result = tx_info.validate();
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            LighterError::InvalidUpdateMarginDirection
        ));
    }

    #[test]
    fn test_create_sub_account_validation_success() {
        let tx_info = L2CreateSubAccountTxInfo {
            account_index: 12345,
            api_key_index: 0,
            expired_at: 1000000,
            nonce: 1,
            sig: None,
            signed_hash: None,
        };

        assert!(tx_info.validate().is_ok());
        assert_eq!(tx_info.get_tx_type(), TX_TYPE_L2_CREATE_SUB_ACCOUNT);
    }
}
