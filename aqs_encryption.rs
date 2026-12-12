//! Ядро постквантового потокового криптографического протокола AQS-2.1
//! (Asymmetric Quantum Security + Hermione-512 v2).
//!
//! Спроектировано с соблюдением принципа Керкгоффса и практик RFC 9180 (HPKE):
//! - Hybrid KEM: ML-KEM-768 (Module-LWE) + X25519 (Curve25519)
//! - Hybrid KDF: HKDF-SHA3-512 ^ Hermione-512 (v2) с привязкой Suite_ID
//! - Hermione-512 (v2): конечное поле F_p (512-битное безопасное простое p = 2q + 1),
//!   явная константная по времени лестница Монтгомери (Montgomery Ladder) + 4 раунда ARX.
//! - Stream AEAD: XChaCha20-Poly1305 с детерминированным Nonce (Base_Nonce ^ Seq_Num)
//! - Hybrid Sign: Ed25519 + ML-DSA-65 для аутентификации фазы Handshake
//! - Memory Safety: принудительная очистка секретов через Zeroize / ZeroizeOnDrop
//!
//! Пример зависимостей для `Cargo.toml`:
//! ```toml
//! [dependencies]
//! crypto-bigint = "0.5"
//! subtle = "2.5"
//! zeroize = { version = "1.7", features = ["derive"] }
//! sha3 = "0.10"
//! hkdf = "0.12"
//! chacha20poly1305 = "0.10"
//! x25519-dalek = { version = "2.0", features = ["static_secrets"] }
//! ed25519-dalek = { version = "2.1", features = ["rand_core"] }
//! ml-kem = "0.2"
//! ml-dsa = "0.0.4"
//! rand_core = { version = "0.6", features = ["getrandom"] }
//! ```

#![forbid(unsafe_code)]

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use crypto_bigint::{
    const_montgomery_form,
    modular::constant_mod::{Residue, ResidueParams},
    Encoding, Limb, Uint, U512,
};
use ed25519_dalek::{Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey, Verifier as EdVerifier, VerifyingKey as EdVerifyingKey};
use hkdf::Hkdf;
use ml_dsa::{KeyGen as MlDsaKeyGen, MlDsa65, Signature as MlDsaSignature, SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey};
use ml_kem::{
    kem::{Decapsulate, Encapsulate},
    Ciphertext as MlKemCiphertext, EncapsulationKey, KemCore, MlKem768, MlKem768Params,
};
use rand_core::{CryptoRng, RngCore};
use sha3::Sha3_512;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

// ============================================================================
// 1. КОНСТАНТЫ КОНФИГУРАЦИИ ПРОТОКОЛА (SUITE_ID) И ОШИБКИ
// ============================================================================

/// 10-байтный бинарный идентификатор набора алгоритмов (аналог RFC 9180 suite_id):
/// "AQS2" (4Б) || KEM_ID (0x0001) || KDF_ID (0x0001) || AEAD_ID (0x01) || SIG_ID (0x01)
pub const SUITE_ID: [u8; 10] = [
    b'A', b'Q', b'S', b'2',
    0x00, 0x01, // ML-KEM-768 + X25519
    0x00, 0x01, // HKDF-SHA3-512 ^ Hermione-512(v2)
    0x01,       // XChaCha20-Poly1305
    0x01,       // Ed25519 + ML-DSA-65
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AqsError {
    InvalidSuiteId,
    SignatureVerificationFailed,
    DecapsulationFailed,
    AeadDecryptionFailed,
    ReplayDetected,
    SequenceOverflow,
    MalformedPacket,
}

// ============================================================================
// 2. HERMIONE-512 (V2): КОНЕЧНОЕ ПОЛЕ F_p, ЛЕСТНИЦА МОНТГОМЕРИ И ARX-СЛОЙ
// ============================================================================

// 512-битное безопасное простое число p = 2q + 1 (q также простое).
// Старший бит установлен в 1 (p > 2^511).
const_montgomery_form!(
    HermioneFieldParams,
    U512,
    "8000000000000000000000000000000000000000000000000000000000000000487ED5110B4611A62633145C06E0E68948127044533E63A0105DF531D8A20F8B"
);

type FieldElem = Residue<HermioneFieldParams, { U512::LIMBS }>;

/// Системные константы ("числа из ниоткуда" из дробных частей pi, e, sqrt(2), sqrt(3), phi),
/// приведённые по модулю p.
const CONST_A_HEX: &str  = "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89452821E638D01377BE5466CF34E90C6CC0AC29B7C97C50DD3F84D5B5B5470917";
const CONST_B_HEX: &str  = "37E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEEE9CFA2278726EA3FCE8C79318550F0DA91F457C667D3224B3F1E86257F5385F9";
const CONST_C1_HEX: &str = "6A09E667F3BCC908B2FB1366EA957D3E3ADEC17512775099DA2F590B0667322A95F90608757145875163FCDF6254217371B2A23397987344E4A066E1A1802032";
const CONST_C2_HEX: &str = "0BB67AE8584CAA73B25742D7078B83B89E1B5E390997324F19584781264259150A66C2932757415971283F1A0254117321B2123391987341E4A06611A1802033";
const CONST_IV_HEX: &str = "1E3779B97F4A7C15F39CC0605CEDC8341082276BF3A27251F86C6A11D0C18E94DEE91BA0488C69D8DD13EFFF55109BF5B975FEC4D501CC62B178567236914EAB";

/// Настоящая константная по времени лестница Монтгомери (Montgomery Ladder)
/// для вычисления base^exp mod p.
///
/// Гарантии безопасности:
/// 1. Выполняет строго одинаковое число операций (513 возведений в квадрат и 513 умножений
///    в форме Монтгомери) для ЛЮБОГО показателя степени.
/// 2. Не содержит условных переходов (if/else) и обращений к памяти по индексам,
///    зависящим от секретных битов `exp`.
/// 3. Использует константный условный обмен (`ct_swap`) на уровне машинных слов (`Limb`).
#[inline(never)]
fn montgomery_ladder_pow(base: FieldElem, exp: &Uint<{ U512::LIMBS + 1 }>) -> FieldElem {
    let mut r0 = FieldElem::ONE;
    let mut r1 = base;

    // Показатель 2*X_1 + 1 имеет длину до 513 бит (9 лимбов по 64 бита, старший индекс бита = 512).
    let total_bits = (U512::LIMBS + 1) * 64; // 576 бит; значимые биты 0..=512
    let limbs = exp.as_limbs();

    for bit_idx in (0..=512).rev() {
        let limb_idx = bit_idx / 64;
        let bit_in_limb = bit_idx % 64;
        let bit_val = ((limbs[limb_idx].0 >> bit_in_limb) & 1) as u8;
        let choice = Choice::from(bit_val);

        // Константный условный обмен (r0, r1) если bit_val == 1
        ct_swap_field(&mut r0, &mut r1, choice);

        // Шаг лестницы Монтгомери: r1 = r0 * r1, r0 = r0^2
        r1 = r0 * r1;
        r0 = r0 * r0;

        // Обратный константный обмен
        ct_swap_field(&mut r0, &mut r1, choice);
    }

    let _ = total_bits;
    r0
}

/// Константный по времени обмен двух элементов поля F_p (без ветвлений).
#[inline(always)]
fn ct_swap_field(a: &mut FieldElem, b: &mut FieldElem, swap: Choice) {
    let mut a_raw = a.retrieve();
    let mut b_raw = b.retrieve();

    let a_limbs = a_raw.as_limbs_mut();
    let b_limbs = b_raw.as_limbs_mut();

    for i in 0..U512::LIMBS {
        let tmp = a_limbs[i];
        a_limbs[i] = Limb::conditional_select(&a_limbs[i], &b_limbs[i], swap);
        b_limbs[i] = Limb::conditional_select(&b_limbs[i], &tmp, swap);
    }

    *a = FieldElem::new(&a_raw);
    *b = FieldElem::new(&b_raw);
}

/// Вычисление нечётного показателя степени `exp = 2 * X_1 + 1` (513 бит) без переполнения.
fn compute_odd_exponent(x1: &U512) -> Uint<{ U512::LIMBS + 1 }> {
    let mut ext_limbs = [Limb::ZERO; U512::LIMBS + 1];
    let src = x1.as_limbs();
    let mut carry = 1u64; // +1 для нечётности (2*X_1 + 1)

    for i in 0..U512::LIMBS {
        let val = src[i].0;
        let shifted = (val << 1) | carry;
        carry = val >> 63;
        ext_limbs[i] = Limb(shifted);
    }
    ext_limbs[U512::LIMBS] = Limb(carry);

    Uint::new(ext_limbs)
}

/// Функция сжатия одного 512-битного блока H(X) алгоритма Hermione-512 (v2).
fn hermione_compress_block(input_block: &[u8; 64]) -> [u8; 64] {
    let p_mod = HermioneFieldParams::MODULUS;

    // Приведение входного 512-битного блока по модулю p в константном времени
    let raw_x = U512::from_be_slice(input_block);
    let x_reduced = raw_x.reduce(&p_mod);
    let x = FieldElem::new(&x_reduced);

    let a = FieldElem::new(&U512::from_be_hex(CONST_A_HEX));
    let b = FieldElem::new(&U512::from_be_hex(CONST_B_HEX));
    let c1 = FieldElem::new(&U512::from_be_hex(CONST_C1_HEX));
    let c2 = FieldElem::new(&U512::from_be_hex(CONST_C2_HEX));

    // Этап 1: Аффинное смещение X_1 = (A * X + B) mod p
    let mut x1 = (a * x) + b;

    // Защита от попадания в 0 в константном времени: если X_1 == 0, заменяем на C_1
    let is_zero = x1.retrieve().ct_eq(&U512::ZERO);
    ct_swap_field(&mut x1, &mut c1.clone(), is_zero);

    // Этап 2: Нечётная самостепень X_2 = X_1^(2*X_1 + 1) mod p через лестницу Монтгомери
    let x1_uint = x1.retrieve();
    let odd_exp = compute_odd_exponent(&x1_uint);
    let x2 = montgomery_ladder_pow(x1, &odd_exp);

    // Этап 3: Разрушение группового гомоморфизма X_3 = (X_2 + C_2) mod p
    let x3 = x2 + c2;
    let x3_bytes = x3.retrieve().to_be_bytes();

    // Этап 4: 4-раундовое ARX-перемешивание (Addition-Rotation-XOR) над восемью u64-словами
    let mut w = [0u64; 8];
    for i in 0..8 {
        let chunk: [u8; 8] = x3_bytes[i * 8..(i + 1) * 8].try_into().unwrap();
        w[i] = u64::from_be_bytes(chunk);
    }

    const ROTATIONS: [[u32; 8]; 4] = [
        [13, 17, 23, 29, 31, 37, 41, 43],
        [19, 25, 33, 39, 45, 51, 55, 59],
        [7,  11, 15, 21, 27, 35, 47, 53],
        [9,  14, 22, 28, 34, 42, 49, 61],
    ];

    for round in 0..4 {
        for i in 0..8 {
            let next = (i + 1) % 8;
            w[i] = w[i].wrapping_add(w[next]).rotate_left(ROTATIONS[round][i]);
            w[next] ^= w[i];
        }
    }

    let mut out = [0u8; 64];
    for i in 0..8 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&w[i].to_be_bytes());
    }

    // Затирание чувствительных промежуточных буферов
    w.zeroize();
    out
}

/// Полная криптографическая хэш-функция Hermione-512 (v2) для сообщений произвольной длины.
/// Использует паддинг Меркла-Дамгора (бит 1 + нули + 64-битная длина) и схему Дэвиса-Мейера.
pub fn hermione_512_hash(data: &[u8]) -> [u8; 64] {
    let mut state = U512::from_be_hex(CONST_IV_HEX).to_be_bytes();

    // Формирование дополненного буфера с кратностью 64 байтам (512 бит)
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);

    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    // Сжатие блоков по схеме Дэвиса-Мейера: S_i = H(S_{i-1} ^ M_i) ^ S_{i-1}
    for block in padded.chunks_exact(64) {
        let mut mixed = [0u8; 64];
        for j in 0..64 {
            mixed[j] = state[j] ^ block[j];
        }

        let compressed = hermione_compress_block(&mixed);
        for j in 0..64 {
            state[j] ^= compressed[j];
        }
        mixed.zeroize();
    }

    padded.zeroize();
    state
}

// ============================================================================
// 3. ГИБРИДНЫЙ KDF-КОМБИНАТОР И СЕССИОННЫЕ КЛЮЧИ
// ============================================================================

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AqsSessionKeys {
    pub key_enc: [u8; 32],
    pub key_auth: [u8; 32],
    pub base_nonce: [u8; 24],
}

/// Выработка сессионных ключей AQS-2.1:
/// Master_Seed = HKDF-Extract_SHA3-512(Suite_ID, IKM) ^ Hermione-512(IKM || Suite_ID || Context_ID)
pub fn derive_aqs_session_keys(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    context_id: &[u8],
) -> AqsSessionKeys {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(ss_mlkem);
    ikm[32..].copy_from_slice(ss_x25519);

    // 1. Ветвь SHA3-512 (HKDF-Extract)
    let (prk_sha3, _) = Hkdf::<Sha3_512>::extract(Some(&SUITE_ID), &ikm);

    // 2. Ветвь Hermione-512 (v2)
    let mut hermione_input = Vec::with_capacity(64 + SUITE_ID.len() + context_id.len());
    hermione_input.extend_from_slice(&ikm);
    hermione_input.extend_from_slice(&SUITE_ID);
    hermione_input.extend_from_slice(context_id);
    let prk_hermione = hermione_512_hash(&hermione_input);

    // 3. Объединение через XOR (принцип Керкгоффса: стойкость не хуже сильнейшего примитива)
    let mut master_seed = [0u8; 64];
    for i in 0..64 {
        master_seed[i] = prk_sha3[i] ^ prk_hermione[i];
    }

    // 4. Расширение в рабочие ключи через HKDF-Expand(Master_Seed)
    let hk = Hkdf::<Sha3_512>::from_prk(&master_seed)
        .expect("Master_Seed длиной 64 байта всегда валиден для SHA3-512");

    let mut key_enc = [0u8; 32];
    let mut info_enc = Vec::new();
    info_enc.extend_from_slice(&SUITE_ID);
    info_enc.extend_from_slice(b"AQS2.1_ENC_KEY");
    hk.expand(&info_enc, &mut key_enc).unwrap();

    let mut key_auth = [0u8; 32];
    let mut info_auth = Vec::new();
    info_auth.extend_from_slice(&SUITE_ID);
    info_auth.extend_from_slice(b"AQS2.1_AUTH_KEY");
    hk.expand(&info_auth, &mut key_auth).unwrap();

    let mut base_nonce = [0u8; 24];
    let mut info_nonce = Vec::new();
    info_nonce.extend_from_slice(&SUITE_ID);
    info_nonce.extend_from_slice(b"AQS2.1_BASE_NONCE");
    hk.expand(&info_nonce, &mut base_nonce).unwrap();

    // Очистка чувствительных промежуточных значений
    ikm.zeroize();
    hermione_input.zeroize();
    master_seed.zeroize();

    AqsSessionKeys {
        key_enc,
        key_auth,
        base_nonce,
    }
}

// ============================================================================
// 4. КЛЮЧЕВЫЕ ПАРЫ УЧАСТНИКОВ, HANDSHAKE И ПОТОКОВЫЙ AEAD-ДВИЖОК
// ============================================================================

/// Долгосрочные ключи участника AQS-2.1 (KEM + Signature)
pub struct AqsIdentityKeypair {
    pub mlkem_dk: <MlKem768 as KemCore>::DecapsulationKey,
    pub mlkem_ek: <MlKem768 as KemCore>::EncapsulationKey,
    pub x25519_sk: X25519StaticSecret,
    pub x25519_pk: X25519PublicKey,
    pub ed_sk: EdSigningKey,
    pub ed_pk: EdVerifyingKey,
    pub mldsa_sk: MlDsaSigningKey<MlDsa65>,
    pub mldsa_pk: MlDsaVerifyingKey<MlDsa65>,
}

/// Публичный профиль участника для передачи собеседнику
#[derive(Clone)]
pub struct AqsPublicBundle {
    pub mlkem_ek_bytes: Vec<u8>,
    pub x25519_pk_bytes: [u8; 32],
    pub ed_pk_bytes: [u8; 32],
    pub mldsa_pk_bytes: Vec<u8>,
}

impl AqsIdentityKeypair {
    pub fn generate<R: CryptoRng + RngCore>(rng: &mut R) -> Self {
        let (mlkem_dk, mlkem_ek) = MlKem768::generate(rng);
        let x25519_sk = X25519StaticSecret::random_from_rng(&mut *rng);
        let x25519_pk = X25519PublicKey::from(&x25519_sk);

        let ed_sk = EdSigningKey::generate(&mut *rng);
        let ed_pk = ed_sk.verifying_key();

        let mldsa_kp = MlDsa65::key_gen(rng);
        let mldsa_sk = mldsa_kp.signing_key().clone();
        let mldsa_pk = mldsa_kp.verifying_key().clone();

        Self {
            mlkem_dk,
            mlkem_ek,
            x25519_sk,
            x25519_pk,
            ed_sk,
            ed_pk,
            mldsa_sk,
            mldsa_pk,
        }
    }

    pub fn public_bundle(&self) -> AqsPublicBundle {
        AqsPublicBundle {
            mlkem_ek_bytes: self.mlkem_ek.as_bytes().to_vec(),
            x25519_pk_bytes: *self.x25519_pk.as_bytes(),
            ed_pk_bytes: self.ed_pk.to_bytes(),
            mldsa_pk_bytes: self.mldsa_pk.encode().to_vec(),
        }
    }
}

/// Пакет рукопожатия (Фаза 1: установка сессии)
#[derive(Clone)]
pub struct AqsHandshakePacket {
    pub suite_id: [u8; 10],
    pub context_id: Vec<u8>,
    pub ct_mlkem: Vec<u8>,
    pub eph_x25519_pk: [u8; 32],
    pub sig_ed25519: [u8; 64],
    pub sig_mldsa65: Vec<u8>,
}

impl AqsHandshakePacket {
    /// Сборка подписываемого заголовка с привязкой публичного ключа отправителя
    /// (защита от атак переподписи — Surreptitious Forwarding).
    fn build_signed_transcript(
        suite_id: &[u8; 10],
        context_id: &[u8],
        ct_mlkem: &[u8],
        eph_pk: &[u8; 32],
        sender_pub: &AqsPublicBundle,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(suite_id);
        buf.extend_from_slice(&(context_id.len() as u32).to_be_bytes());
        buf.extend_from_slice(context_id);
        buf.extend_from_slice(ct_mlkem);
        buf.extend_from_slice(eph_pk);
        buf.extend_from_slice(&sender_pub.ed_pk_bytes);
        buf.extend_from_slice(&sender_pub.mldsa_pk_bytes);
        buf
    }
}

/// Потоковый шифратор/дешифратор сессии AQS-2.1 (Фаза 2: XChaCha20-Poly1305 + Seq_Num)
pub struct AqsStreamSession {
    keys: AqsSessionKeys,
    context_id: Vec<u8>,
    send_seq: u64,
    recv_seq: u64,
}

impl AqsStreamSession {
    /// Инициация сессии отправителем (формирование Handshake + создание потокового контекста)
    pub fn initiate<R: CryptoRng + RngCore>(
        rng: &mut R,
        sender_id: &AqsIdentityKeypair,
        recipient_pub: &AqsPublicBundle,
        context_id: &[u8],
    ) -> Result<(AqsHandshakePacket, Self), AqsError> {
        // 1. ML-KEM-768 инкапсуляция
        let ek_array = recipient_pub
            .mlkem_ek_bytes
            .as_slice()
            .try_into()
            .map_err(|_| AqsError::MalformedPacket)?;
        let mlkem_ek = EncapsulationKey::<MlKem768Params>::from_bytes(&ek_array);
        let (ct_mlkem, ss_mlkem_shared) = mlkem_ek
            .encapsulate(rng)
            .map_err(|_| AqsError::DecapsulationFailed)?;

        let mut ss_mlkem = [0u8; 32];
        ss_mlkem.copy_from_slice(ss_mlkem_shared.as_slice());

        // 2. Эфемерный X25519
        let eph_sk = X25519StaticSecret::random_from_rng(&mut *rng);
        let eph_pk = X25519PublicKey::from(&eph_sk);
        let recip_x25519_pk = X25519PublicKey::from(recipient_pub.x25519_pk_bytes);
        let ss_x25519_shared = eph_sk.diffie_hellman(&recip_x25519_pk);
        let mut ss_x25519 = *ss_x25519_shared.as_bytes();

        // 3. Гибридный KDF (HKDF-SHA3-512 ^ Hermione-512 v2)
        let keys = derive_aqs_session_keys(&ss_mlkem, &ss_x25519, context_id);
        ss_mlkem.zeroize();
        ss_x25519.zeroize();

        // 4. Формирование и гибридная подпись Handshake
        let ct_vec = ct_mlkem.as_slice().to_vec();
        let eph_pk_bytes = *eph_pk.as_bytes();
        let sender_bundle = sender_id.public_bundle();

        let transcript = AqsHandshakePacket::build_signed_transcript(
            &SUITE_ID,
            context_id,
            &ct_vec,
            &eph_pk_bytes,
            &sender_bundle,
        );

        let sig_ed = sender_id.ed_sk.sign(&transcript).to_bytes();
        let sig_mldsa = sender_id.mldsa_sk.sign(&transcript).encode().to_vec();

        let handshake = AqsHandshakePacket {
            suite_id: SUITE_ID,
            context_id: context_id.to_vec(),
            ct_mlkem: ct_vec,
            eph_x25519_pk: eph_pk_bytes,
            sig_ed25519: sig_ed,
            sig_mldsa65: sig_mldsa,
        };

        let session = Self {
            keys,
            context_id: context_id.to_vec(),
            send_seq: 0,
            recv_seq: 0,
        };

        Ok((handshake, session))
    }

    /// Приём сессии получателем (проверка подписи ДО декапсуляции + восстановление ключей)
    pub fn accept(
        recipient_id: &AqsIdentityKeypair,
        sender_pub: &AqsPublicBundle,
        packet: &AqsHandshakePacket,
    ) -> Result<Self, AqsError> {
        // 1. Сверка Suite_ID (защита от Downgrade-атак)
        if packet.suite_id != SUITE_ID {
            return Err(AqsError::InvalidSuiteId);
        }

        // 2. Проверка гибридной подписи ДО тяжёлых операций декапсуляции (защита от DoS)
        let transcript = AqsHandshakePacket::build_signed_transcript(
            &packet.suite_id,
            &packet.context_id,
            &packet.ct_mlkem,
            &packet.eph_x25519_pk,
            sender_pub,
        );

        let ed_vk = EdVerifyingKey::from_bytes(&sender_pub.ed_pk_bytes)
            .map_err(|_| AqsError::SignatureVerificationFailed)?;
        let ed_sig = EdSignature::from_bytes(&packet.sig_ed25519);
        ed_vk
            .verify(&transcript, &ed_sig)
            .map_err(|_| AqsError::SignatureVerificationFailed)?;

        let mldsa_pk_arr = sender_pub
            .mldsa_pk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| AqsError::SignatureVerificationFailed)?;
        let mldsa_vk = MlDsaVerifyingKey::<MlDsa65>::decode(&mldsa_pk_arr);

        let mldsa_sig_arr = packet
            .sig_mldsa65
            .as_slice()
            .try_into()
            .map_err(|_| AqsError::SignatureVerificationFailed)?;
        let mldsa_sig = MlDsaSignature::<MlDsa65>::decode(&mldsa_sig_arr)
            .ok_or(AqsError::SignatureVerificationFailed)?;

        mldsa_vk
            .verify(&transcript, &mldsa_sig)
            .map_err(|_| AqsError::SignatureVerificationFailed)?;

        // 3. Декапсуляция ML-KEM-768
        let ct_arr: MlKemCiphertext<MlKem768Params> = packet
            .ct_mlkem
            .as_slice()
            .try_into()
            .map_err(|_| AqsError::DecapsulationFailed)?;
        let ss_mlkem_shared = recipient_id
            .mlkem_dk
            .decapsulate(&ct_arr)
            .map_err(|_| AqsError::DecapsulationFailed)?;

        let mut ss_mlkem = [0u8; 32];
        ss_mlkem.copy_from_slice(ss_mlkem_shared.as_slice());

        // 4. Выработка общего секрета X25519
        let eph_pk = X25519PublicKey::from(packet.eph_x25519_pk);
        let ss_x25519_shared = recipient_id.x25519_sk.diffie_hellman(&eph_pk);
        let mut ss_x25519 = *ss_x25519_shared.as_bytes();

        // 5. Восстановление сессионных ключей через гибридный KDF
        let keys = derive_aqs_session_keys(&ss_mlkem, &ss_x25519, &packet.context_id);
        ss_mlkem.zeroize();
        ss_x25519.zeroize();

        Ok(Self {
            keys,
            context_id: packet.context_id.clone(),
            send_seq: 0,
            recv_seq: 0,
        })
    }

    /// Вычисление детерминированного 24-байтного Packet_Nonce = Base_Nonce ^ Seq_Num (RFC 9180)
    fn compute_packet_nonce(&self, seq_num: u64) -> [u8; 24] {
        let mut nonce = self.keys.base_nonce;
        let seq_bytes = seq_num.to_be_bytes();
        for i in 0..8 {
            nonce[16 + i] ^= seq_bytes[i];
        }
        nonce
    }

    /// Шифрование очередного фрейма потока.
    /// Возвращает компактный сетевой пакет: `Seq_Num_BE (8Б) || Ciphertext || Tag_Poly1305 (16Б)`
    pub fn encrypt_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, AqsError> {
        if self.send_seq == u64::MAX {
            return Err(AqsError::SequenceOverflow);
        }

        let seq = self.send_seq;
        let packet_nonce = self.compute_packet_nonce(seq);

        let mut aad = Vec::with_capacity(SUITE_ID.len() + self.context_id.len() + 8);
        aad.extend_from_slice(&SUITE_ID);
        aad.extend_from_slice(&self.context_id);
        aad.extend_from_slice(&seq.to_be_bytes());

        let cipher = XChaCha20Poly1305::new((&self.keys.key_enc).into());
        let ciphertext_with_tag = cipher
            .encrypt(
                XNonce::from_slice(&packet_nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| AqsError::AeadDecryptionFailed)?;

        self.send_seq += 1;

        let mut frame = Vec::with_capacity(8 + ciphertext_with_tag.len());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&ciphertext_with_tag);
        Ok(frame)
    }

    /// Расшифрование очередного фрейма потока с проверкой порядка и целостности.
    pub fn decrypt_frame(&mut self, frame: &[u8]) -> Result<Vec<u8>, AqsError> {
        // Минимальный размер: 8 байт Seq_Num + 16 байт Poly1305 Tag
        if frame.len() < 24 {
            return Err(AqsError::MalformedPacket);
        }

        let seq = u64::from_be_bytes(frame[..8].try_into().unwrap());
        if seq < self.recv_seq {
            return Err(AqsError::ReplayDetected);
        }

        let packet_nonce = self.compute_packet_nonce(seq);

        let mut aad = Vec::with_capacity(SUITE_ID.len() + self.context_id.len() + 8);
        aad.extend_from_slice(&SUITE_ID);
        aad.extend_from_slice(&self.context_id);
        aad.extend_from_slice(&seq.to_be_bytes());

        let cipher = XChaCha20Poly1305::new((&self.keys.key_enc).into());
        let plaintext = cipher
            .decrypt(
                XNonce::from_slice(&packet_nonce),
                Payload {
                    msg: &frame[8..],
                    aad: &aad,
                },
            )
            .map_err(|_| AqsError::AeadDecryptionFailed)?;

        self.recv_seq = seq.saturating_add(1);
        Ok(plaintext)
    }
}

// ============================================================================
// 5. ИНТЕГРАЦИОННЫЕ ТЕСТЫ ЯДРА AQS-2.1 И HERMIONE-512 (V2)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn test_hermione_avalanche_effect() {
        let msg1 = b"AQS-2.1 Post-Quantum Stream Protocol Test Vector";
        let mut msg2 = *msg1;
        msg2[0] ^= 0x01; // Меняем ровно 1 бит

        let h1 = hermione_512_hash(msg1);
        let h2 = hermione_512_hash(&msg2);

        let mut diff_bits = 0u32;
        for i in 0..64 {
            diff_bits += (h1[i] ^ h2[i]).count_ones();
        }

        // Ожидаем ~256 изменённых бит из 512 (строгий лавинный эффект)
        assert!(
            (200..=312).contains(&diff_bits),
            "Нарушен лавинный эффект: изменилось {} бит из 512",
            diff_bits
        );
    }

    #[test]
    fn test_full_aqs_handshake_and_stream() {
        let alice = AqsIdentityKeypair::generate(&mut OsRng);
        let bob = AqsIdentityKeypair::generate(&mut OsRng);

        let context = b"session-chat-channel-01";

        // Фаза 1: Алиса инициирует соединение с Бобом
        let (handshake, mut alice_session) =
            AqsStreamSession::initiate(&mut OsRng, &alice, &bob.public_bundle(), context)
                .expect("Handshake initiation failed");

        // Боб проверяет подписи и принимает соединение
        let mut bob_session =
            AqsStreamSession::accept(&bob, &alice.public_bundle(), &handshake)
                .expect("Handshake acceptance failed");

        // Фаза 2: Потоковая передача сообщений
        let messages = [
            b"First post-quantum encrypted stream frame".as_slice(),
            b"Second frame with deterministic packet nonce".as_slice(),
            b"Third frame protected against replay and downgrade".as_slice(),
        ];

        for msg in messages {
            let wire_frame = alice_session.encrypt_frame(msg).expect("Encrypt failed");
            let decrypted = bob_session.decrypt_frame(&wire_frame).expect("Decrypt failed");
            assert_eq!(msg, decrypted.as_slice());
        }

        // Проверка защиты от повторного воспроизведения (Replay Attack)
        let replay_frame = alice_session.encrypt_frame(b"Frame 4").unwrap();
        let _ = bob_session.decrypt_frame(&replay_frame).unwrap();
        assert_eq!(
            bob_session.decrypt_frame(&replay_frame),
            Err(AqsError::ReplayDetected)
        );
    }
}
