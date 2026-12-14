// Copyright 2026 Mozaga Foundation
// SPDX-License-Identifier: Apache-2.0
//
// Independent Metal port of the Zaga hash. Built only with the `metal` feature;
// never used for consensus checks.

#include <metal_stdlib>
using namespace metal;

constant uint SHA3_RATE = 72;
constant uchar DOMAIN_TAG[] = {'Z','A','G','A','-','P','O','W','-','V','1'};
constant uchar LABEL_HASH_SEED[] = {'H','A','S','H','-','S','E','E','D'};
constant uchar LABEL_SCRATCHPAD[] = {'S','C','R','A','T','C','H','P','A','D'};
constant uchar LABEL_REGISTERS[] = {'R','E','G','I','S','T','E','R','S'};
constant uchar LABEL_FINAL[] = {'F','I','N','A','L'};
constant uchar LABEL_DATASET_INIT[] = {'D','A','T','A','S','E','T','-','I','N','I','T'};
constant uchar LABEL_DATASET_FINAL[] = {'D','A','T','A','S','E','T','-','F','I','N','A','L'};

constant ulong KECCAK_RC[24] = {
    0x0000000000000001UL, 0x0000000000008082UL,
    0x800000000000808aUL, 0x8000000080008000UL,
    0x000000000000808bUL, 0x0000000080000001UL,
    0x8000000080008081UL, 0x8000000000008009UL,
    0x000000000000008aUL, 0x0000000000000088UL,
    0x0000000080008009UL, 0x000000008000000aUL,
    0x000000008000808bUL, 0x800000000000008bUL,
    0x8000000000008089UL, 0x8000000000008003UL,
    0x8000000000008002UL, 0x8000000000000080UL,
    0x000000000000800aUL, 0x800000008000000aUL,
    0x8000000080008081UL, 0x8000000000008080UL,
    0x0000000080000001UL, 0x8000000080008008UL,
};

constant uint KECCAK_ROTC[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
};

constant uint KECCAK_PILN[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
};

struct Sha3State {
    ulong lanes[25];
    uchar block[72];
    uint position;
};

struct ZagaParams {
    ulong dataset_items;
    ulong cache_items;
    ulong scratch_lines;
    uint vm_rounds;
    uint input_length;
    uint dataset_parents;
    uint cache_mode;
};

inline ulong rotate_left(ulong value, ulong amount) {
    ulong shift = amount & 63UL;
    return (value << shift) | (value >> ((64UL - shift) & 63UL));
}

inline ulong avalanche64(ulong value) {
    value ^= value >> 30;
    value *= 0xbf58476d1ce4e5b9UL;
    value ^= value >> 27;
    value *= 0x94d049bb133111ebUL;
    return value ^ (value >> 31);
}

inline ulong reverse_bytes64(ulong value) {
    value = ((value & 0x00ff00ff00ff00ffUL) << 8) |
            ((value >> 8) & 0x00ff00ff00ff00ffUL);
    value = ((value & 0x0000ffff0000ffffUL) << 16) |
            ((value >> 16) & 0x0000ffff0000ffffUL);
    return (value << 32) | (value >> 32);
}

inline ulong multiply_high64(ulong left, ulong right) {
    ulong left_low = left & 0xffffffffUL;
    ulong left_high = left >> 32;
    ulong right_low = right & 0xffffffffUL;
    ulong right_high = right >> 32;
    ulong word0 = left_low * right_low;
    ulong carry = left_high * right_low + (word0 >> 32);
    ulong word1 = carry & 0xffffffffUL;
    ulong word2 = carry >> 32;
    word1 += left_low * right_high;
    return left_high * right_high + word2 + (word1 >> 32);
}

inline ulong load_le64_thread(thread const uchar *data) {
    ulong value = 0;
    for (uint index = 0; index < 8; index++) {
        value |= ((ulong)data[index]) << (index * 8);
    }
    return value;
}

inline ulong load_le64_device(device const uchar *data) {
    ulong value = 0;
    for (uint index = 0; index < 8; index++) {
        value |= ((ulong)data[index]) << (index * 8);
    }
    return value;
}

inline void store_le64_thread(ulong value, thread uchar *data) {
    for (uint index = 0; index < 8; index++) {
        data[index] = (uchar)(value >> (index * 8));
    }
}

inline void store_le64_device(ulong value, device uchar *data) {
    for (uint index = 0; index < 8; index++) {
        data[index] = (uchar)(value >> (index * 8));
    }
}

inline void keccak_permute(thread ulong *state) {
    ulong columns[5];
    for (uint round = 0; round < 24; round++) {
        for (uint column = 0; column < 5; column++) {
            columns[column] = state[column] ^ state[column + 5] ^
                              state[column + 10] ^ state[column + 15] ^
                              state[column + 20];
        }
        for (uint column = 0; column < 5; column++) {
            ulong theta = columns[(column + 4) % 5] ^
                          rotate_left(columns[(column + 1) % 5], 1);
            for (uint row = 0; row < 25; row += 5) {
                state[row + column] ^= theta;
            }
        }

        ulong current = state[1];
        for (uint index = 0; index < 24; index++) {
            uint destination = KECCAK_PILN[index];
            ulong next = state[destination];
            state[destination] = rotate_left(current, KECCAK_ROTC[index]);
            current = next;
        }

        for (uint row = 0; row < 25; row += 5) {
            for (uint column = 0; column < 5; column++) {
                columns[column] = state[row + column];
            }
            for (uint column = 0; column < 5; column++) {
                state[row + column] ^=
                    (~columns[(column + 1) % 5]) & columns[(column + 2) % 5];
            }
        }
        state[0] ^= KECCAK_RC[round];
    }
}

inline void sha3_absorb(thread Sha3State &hash) {
    for (uint lane = 0; lane < SHA3_RATE / 8; lane++) {
        hash.lanes[lane] ^= load_le64_thread(hash.block + lane * 8);
    }
    keccak_permute(hash.lanes);
    for (uint index = 0; index < SHA3_RATE; index++) {
        hash.block[index] = 0;
    }
    hash.position = 0;
}

inline void sha3_init(thread Sha3State &hash) {
    for (uint index = 0; index < 25; index++) {
        hash.lanes[index] = 0;
    }
    for (uint index = 0; index < SHA3_RATE; index++) {
        hash.block[index] = 0;
    }
    hash.position = 0;
}

inline void sha3_write_byte(thread Sha3State &hash, uchar value) {
    hash.block[hash.position++] = value;
    if (hash.position == SHA3_RATE) {
        sha3_absorb(hash);
    }
}

inline void sha3_write_u32(thread Sha3State &hash, uint value) {
    for (uint index = 0; index < 4; index++) {
        sha3_write_byte(hash, (uchar)(value >> (index * 8)));
    }
}

inline void sha3_write_u64(thread Sha3State &hash, ulong value) {
    for (uint index = 0; index < 8; index++) {
        sha3_write_byte(hash, (uchar)(value >> (index * 8)));
    }
}

inline void sha3_write_constant(
    thread Sha3State &hash,
    constant const uchar *data,
    uint length) {
    for (uint index = 0; index < length; index++) {
        sha3_write_byte(hash, data[index]);
    }
}

inline void sha3_write_thread(
    thread Sha3State &hash,
    thread const uchar *data,
    ulong length) {
    for (ulong index = 0; index < length; index++) {
        sha3_write_byte(hash, data[index]);
    }
}

inline void sha3_write_device(
    thread Sha3State &hash,
    device const uchar *data,
    ulong length) {
    for (ulong index = 0; index < length; index++) {
        sha3_write_byte(hash, data[index]);
    }
}

inline void sha3_start(
    thread Sha3State &hash,
    constant const uchar *label,
    uint label_length) {
    sha3_init(hash);
    sha3_write_u32(hash, 11);
    sha3_write_constant(hash, DOMAIN_TAG, 11);
    sha3_write_u32(hash, label_length);
    sha3_write_constant(hash, label, label_length);
}

inline void sha3_part_thread(
    thread Sha3State &hash,
    thread const uchar *data,
    ulong length) {
    sha3_write_u64(hash, length);
    sha3_write_thread(hash, data, length);
}

inline void sha3_part_device(
    thread Sha3State &hash,
    device const uchar *data,
    ulong length) {
    sha3_write_u64(hash, length);
    sha3_write_device(hash, data, length);
}

inline void sha3_finish(thread Sha3State &hash, thread uchar *output) {
    hash.block[hash.position] ^= 0x06;
    hash.block[SHA3_RATE - 1] ^= 0x80;
    sha3_absorb(hash);
    for (uint lane = 0; lane < 8; lane++) {
        store_le64_thread(hash.lanes[lane], output + lane * 8);
    }
}

inline void zaga_cache_dataset_item(
    device const uchar *cache,
    device const uchar *config_id,
    device const uchar *seed_id,
    constant ZagaParams &params,
    ulong item_index,
    thread ulong *output_words) {
    uchar index_bytes[8];
    store_le64_thread(item_index, index_bytes);
    ulong seed_word = load_le64_device(seed_id);
    ulong base_index = avalanche64(item_index ^ seed_word) % params.cache_items;
    device const uchar *base_item = cache + base_index * 64UL;

    Sha3State hash;
    uchar state_bytes[64];
    sha3_start(hash, LABEL_DATASET_INIT, 12);
    sha3_part_device(hash, seed_id, 64);
    sha3_part_device(hash, config_id, 64);
    sha3_part_thread(hash, index_bytes, 8);
    sha3_part_device(hash, base_item, 64);
    sha3_finish(hash, state_bytes);

    ulong state[8];
    for (uint lane = 0; lane < 8; lane++) {
        state[lane] = load_le64_thread(state_bytes + lane * 8);
    }
    for (uint parent = 0; parent < params.dataset_parents; parent++) {
        uint lane = parent & 7;
        ulong selector = state[lane] ^ state[(lane + 3) & 7] ^ item_index;
        selector ^= (ulong)(parent + 1) * 0xd6e8feb86659fd93UL;
        selector = avalanche64(selector);
        ulong parent_index = selector % params.cache_items;
        device const uchar *parent_item = cache + parent_index * 64UL;
        ulong parent_words[8];
        for (uint word = 0; word < 8; word++) {
            parent_words[word] = load_le64_device(parent_item + word * 8);
        }
        for (uint word = 0; word < 8; word++) {
            ulong left = state[(word + 7) & 7];
            ulong right = state[(word + 1) & 7];
            ulong source = parent_words[(word + parent) & 7];
            ulong value = (state[word] ^ source) + (left ^ selector);
            value += (ulong)(word + 1) * 0x9e3779b97f4a7c15UL;
            state[word] = rotate_left(value, right + (ulong)parent + (ulong)word);
        }
    }

    uchar mixed[64];
    uchar result[64];
    for (uint lane = 0; lane < 8; lane++) {
        store_le64_thread(state[lane], mixed + lane * 8);
    }
    sha3_start(hash, LABEL_DATASET_FINAL, 13);
    sha3_part_device(hash, seed_id, 64);
    sha3_part_thread(hash, index_bytes, 8);
    sha3_part_thread(hash, mixed, 64);
    sha3_finish(hash, result);
    for (uint lane = 0; lane < 8; lane++) {
        output_words[lane] = load_le64_thread(result + lane * 8);
    }
}

kernel void zaga_hash_batch(
    device const uchar *dataset_or_cache [[buffer(0)]],
    device const uchar *config_id [[buffer(1)]],
    device const uchar *seed_id [[buffer(2)]],
    device const uchar *input [[buffer(3)]],
    device const ulong *nonces [[buffer(4)]],
    device uchar *scratchpads [[buffer(5)]],
    device uchar *digests [[buffer(6)]],
    constant ZagaParams &params [[buffer(7)]],
    uint gid [[thread_position_in_grid]]) {
    device uchar *scratchpad = scratchpads + ((ulong)gid * params.scratch_lines * 64UL);

    uchar nonce_bytes[8];
    store_le64_thread(nonces[gid], nonce_bytes);
    uchar hash_seed[64];
    Sha3State hash;
    sha3_start(hash, LABEL_HASH_SEED, 9);
    sha3_part_device(hash, config_id, 64);
    sha3_part_device(hash, seed_id, 64);
    sha3_part_thread(hash, nonce_bytes, 8);
    sha3_part_device(hash, input, params.input_length);
    sha3_finish(hash, hash_seed);

    uchar previous[64];
    for (uint index = 0; index < 64; index++) {
        previous[index] = hash_seed[index];
    }
    for (ulong line_index = 0; line_index < params.scratch_lines; line_index++) {
        uchar index_bytes[8];
        uchar line[64];
        store_le64_thread(line_index, index_bytes);
        sha3_start(hash, LABEL_SCRATCHPAD, 10);
        sha3_part_thread(hash, hash_seed, 64);
        sha3_part_thread(hash, index_bytes, 8);
        sha3_part_thread(hash, previous, 64);
        sha3_finish(hash, line);
        for (uint byte_index = 0; byte_index < 64; byte_index++) {
            scratchpad[line_index * 64UL + byte_index] = line[byte_index];
            previous[byte_index] = line[byte_index];
        }
    }

    ulong registers[16];
    for (uint lane = 0; lane < 8; lane++) {
        registers[lane] = load_le64_thread(hash_seed + lane * 8);
    }
    uchar expanded[64];
    sha3_start(hash, LABEL_REGISTERS, 9);
    sha3_part_thread(hash, hash_seed, 64);
    sha3_finish(hash, expanded);
    for (uint lane = 0; lane < 8; lane++) {
        registers[lane + 8] = load_le64_thread(expanded + lane * 8);
    }

    for (uint round = 0; round < params.vm_rounds; round++) {
        ulong round64 = round;
        uint lane_a = round & 15;
        uint lane_b = (round + 5) & 15;
        ulong scratch_index = avalanche64(
            registers[lane_a] ^ rotate_left(registers[lane_b], round64) ^
            (round64 + 1UL) * 0x9e3779b97f4a7c15UL
        ) % params.scratch_lines;
        ulong dataset_index = avalanche64(
            registers[(lane_a + 7) & 15] + registers[(lane_b + 3) & 15] +
            scratch_index ^ (round64 + 1UL) * 0xd6e8feb86659fd93UL
        ) % params.dataset_items;

        ulong data_words[8];
        ulong scratch_words[8];
        device uchar *scratch_line = scratchpad + scratch_index * 64UL;
        if (params.cache_mode != 0) {
            zaga_cache_dataset_item(
                dataset_or_cache,
                config_id,
                seed_id,
                params,
                dataset_index,
                data_words
            );
        } else {
            device const uchar *data_item = dataset_or_cache + dataset_index * 64UL;
            for (uint lane = 0; lane < 8; lane++) {
                data_words[lane] = load_le64_device(data_item + lane * 8);
            }
        }
        for (uint lane = 0; lane < 8; lane++) {
            scratch_words[lane] = load_le64_device(scratch_line + lane * 8);
        }

        ulong opcode = registers[(lane_a + 11) & 15] ^
                       data_words[round & 7] ^
                       scratch_words[(round + 3) & 7];
        for (uint lane = 0; lane < 8; lane++) {
            uint destination = (lane + (round & 7)) & 15;
            uint source = (destination + 9) & 15;
            ulong x = scratch_words[lane];
            ulong y = data_words[(lane + (uint)(registers[source] & 7UL)) & 7];
            ulong a = registers[destination];
            ulong b = registers[source];
            ulong value;
            switch ((opcode + lane) & 7UL) {
                case 0:
                    value = (a + x) ^ rotate_left(y, b);
                    break;
                case 1: {
                    ulong multiplier_left = a ^ x;
                    ulong multiplier_right = y | 1UL;
                    value = multiply_high64(multiplier_left, multiplier_right) ^
                            (multiplier_left * multiplier_right);
                    break;
                }
                case 2:
                    value = a + x * 0x9e3779b97f4a7c15UL + y;
                    break;
                case 3:
                    value = rotate_left(a + y, x) ^ b;
                    break;
                case 4:
                    value = ((a & y) ^ ((~a) & x)) + b;
                    break;
                case 5:
                    value = reverse_bytes64(a + x) ^ rotate_left(y, round64);
                    break;
                case 6:
                    value = (a ^ rotate_left(x, y)) +
                            (b ^ data_words[(lane + 5) & 7]);
                    break;
                default:
                    value = avalanche64(a + x + y + b);
                    break;
            }
            registers[destination] = value;
            scratch_words[lane] ^=
                rotate_left(value + data_words[(lane + 1) & 7], registers[source]);
        }
        for (uint lane = 0; lane < 8; lane++) {
            store_le64_device(scratch_words[lane], scratch_line + lane * 8);
        }
    }

    uchar encoded_registers[128];
    for (uint lane = 0; lane < 16; lane++) {
        store_le64_thread(registers[lane], encoded_registers + lane * 8);
    }
    uchar result[64];
    sha3_start(hash, LABEL_FINAL, 5);
    sha3_part_thread(hash, hash_seed, 64);
    sha3_part_thread(hash, encoded_registers, 128);
    sha3_part_device(hash, scratchpad, params.scratch_lines * 64UL);
    sha3_finish(hash, result);
    for (uint index = 0; index < 64; index++) {
        digests[(ulong)gid * 64UL + index] = result[index];
    }
}
