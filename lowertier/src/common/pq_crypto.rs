use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use snow::{
    params::{CipherChoice, DHChoice, HashChoice, KemChoice, NoiseParams},
    resolvers::{CryptoResolver, DefaultResolver},
    types::{Cipher, Dh, Hash, Kem, Random},
};

pub(crate) const HANDSHAKE_BUFFER_BYTES: usize = 8192;

pub(crate) enum NoiseHandshake {
    Peer,
    Relay,
    RemoteSecret,
}

pub(crate) fn noise_builder(
    pattern: NoiseHandshake,
) -> Result<snow::Builder<'static>, snow::Error> {
    let (handshake, name) = match pattern {
        NoiseHandshake::Peer => ("XXhfs", "Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256"),
        NoiseHandshake::Relay => ("IKhfs", "Noise_IKhfs_25519+MLKEM768_ChaChaPoly_SHA256"),
        NoiseHandshake::RemoteSecret => (
            "XXhfs+psk3",
            "Noise_XXhfs+psk3_25519+MLKEM768_ChaChaPoly_SHA256",
        ),
    };
    // Snow 0.10 has a closed KEM selector enum. This selector is used only
    // to dispatch to our resolver; the actual wire name is MLKEM768 and
    // participates in Noise's transcript hash. No Kyber provider is enabled.
    let params = NoiseParams::new(
        name.to_owned(),
        "Noise".parse()?,
        handshake.parse()?,
        "25519".parse()?,
        Some(KemChoice::Kyber1024),
        "ChaChaPoly".parse()?,
        "SHA256".parse()?,
    );
    Ok(snow::Builder::with_resolver(
        params,
        Box::new(HybridResolver),
    ))
}

struct HybridResolver;

impl CryptoResolver for HybridResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        DefaultResolver.resolve_dh(choice)
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(choice)
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        DefaultResolver.resolve_cipher(choice)
    }

    fn resolve_kem(&self, choice: &KemChoice) -> Option<Box<dyn Kem>> {
        match choice {
            KemChoice::Kyber1024 => Some(Box::new(MlKem768 {
                private: None,
                public: [0; 1184],
            })),
        }
    }
}

struct MlKem768 {
    private: Option<DecapsulationKey>,
    public: [u8; 1184],
}

impl Kem for MlKem768 {
    fn name(&self) -> &'static str {
        "MLKEM768"
    }

    fn pub_len(&self) -> usize {
        1184
    }

    fn ciphertext_len(&self) -> usize {
        1088
    }

    fn shared_secret_len(&self) -> usize {
        32
    }

    fn generate(&mut self, _rng: &mut dyn Random) {
        // Snow's KEM generation interface is infallible. An RNG/provider
        // failure must never result in a handshake with a substitute key.
        let private =
            DecapsulationKey::generate(&ML_KEM_768).expect("ML-KEM-768 key generation failed");
        let public = private.encapsulation_key().expect("ML-KEM-768 public key");
        self.public.copy_from_slice(
            public
                .key_bytes()
                .expect("ML-KEM-768 key encoding")
                .as_ref(),
        );
        self.private = Some(private);
    }

    fn pubkey(&self) -> &[u8] {
        &self.public
    }

    fn encapsulate(
        &self,
        pubkey: &[u8],
        shared_secret_out: &mut [u8],
        ciphertext_out: &mut [u8],
    ) -> Result<(usize, usize), snow::Error> {
        let public = EncapsulationKey::new(&ML_KEM_768, pubkey).map_err(|_| snow::Error::Kem)?;
        let (ciphertext, secret) = public.encapsulate().map_err(|_| snow::Error::Kem)?;
        shared_secret_out
            .get_mut(..32)
            .ok_or(snow::Error::Kem)?
            .copy_from_slice(secret.as_ref());
        ciphertext_out
            .get_mut(..1088)
            .ok_or(snow::Error::Kem)?
            .copy_from_slice(ciphertext.as_ref());
        Ok((32, 1088))
    }

    fn decapsulate(
        &self,
        ciphertext: &[u8],
        shared_secret_out: &mut [u8],
    ) -> Result<usize, snow::Error> {
        let secret = self
            .private
            .as_ref()
            .ok_or(snow::Error::Kem)?
            .decapsulate(Ciphertext::from(ciphertext))
            .map_err(|_| snow::Error::Kem)?;
        shared_secret_out
            .get_mut(..32)
            .ok_or(snow::Error::Kem)?
            .copy_from_slice(secret.as_ref());
        Ok(32)
    }
}

/// The only key exchange group for LT-owned TLS connections.
pub(crate) fn tls_provider() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider
}

#[cfg(unix)]
pub(crate) fn ssh_preferred() -> russh::Preferred {
    use russh::{cipher, kex};
    russh::Preferred {
        kex: std::borrow::Cow::Borrowed(&[
            kex::MLKEM768X25519_SHA256,
            kex::EXTENSION_SUPPORT_AS_CLIENT,
            kex::EXTENSION_SUPPORT_AS_SERVER,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
        ]),
        cipher: std::borrow::Cow::Borrowed(&[cipher::CHACHA20_POLY1305, cipher::AES_256_GCM]),
        ..Default::default()
    }
}
