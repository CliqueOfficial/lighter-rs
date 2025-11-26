use poseidon_hash::{permute, Goldilocks};

pub(crate) type HashOut = [Goldilocks; 4];

const POSEIDON_WIDTH: usize = 12;
const POSEIDON_RATE: usize = 8;
const HASH_NO_PAD_WIDTH: usize = 4;

pub(crate) fn push_u32(elements: &mut Vec<Goldilocks>, value: u32) {
    elements.push(Goldilocks::from(value as u64));
}

pub(crate) fn push_i64(elements: &mut Vec<Goldilocks>, value: i64) {
    elements.push(Goldilocks::from_i64(value));
}

pub(crate) fn push_split_u64(elements: &mut Vec<Goldilocks>, value: u64) {
    let low = (value & 0xffff_ffff) as u32;
    let high = (value >> 32) as u32;
    push_u32(elements, low);
    push_u32(elements, high);
}

pub(crate) fn hash_no_pad(input: &[Goldilocks]) -> HashOut {
    let outputs = hash_n_to_m_no_pad(input, HASH_NO_PAD_WIDTH);
    [outputs[0], outputs[1], outputs[2], outputs[3]]
}

pub(crate) fn hash_two_to_one(left: &HashOut, right: &HashOut) -> HashOut {
    let mut input = Vec::with_capacity(HASH_NO_PAD_WIDTH * 2);
    input.extend_from_slice(left);
    input.extend_from_slice(right);
    hash_no_pad(&input)
}

pub(crate) fn append_hash_out(elements: &mut Vec<Goldilocks>, hash: &HashOut) {
    elements.extend_from_slice(hash);
}

fn hash_n_to_m_no_pad(input: &[Goldilocks], num_outputs: usize) -> Vec<Goldilocks> {
    let mut perm = [Goldilocks::zero(); POSEIDON_WIDTH];
    let mut offset = 0;

    while offset < input.len() {
        let chunk_len = POSEIDON_RATE.min(input.len() - offset);
        for j in 0..chunk_len {
            perm[j] = input[offset + j];
        }
        permute(&mut perm);
        offset += chunk_len;
    }

    let mut outputs = Vec::with_capacity(num_outputs);
    loop {
        for i in 0..POSEIDON_RATE {
            outputs.push(perm[i]);
            if outputs.len() == num_outputs {
                return outputs;
            }
        }
        permute(&mut perm);
    }
}
