//! The certificate chain as PEM, with a note above each certificate

use crate::brand;
use crate::models::CertificateInfo;
use crate::sections;

/// Text outside the BEGIN and END lines is ignored by everything that reads PEM
pub fn chain(chain: &[CertificateInfo]) -> String {
    let mut out = format!("# Certificate chain, saved by {}\n", brand::byline());
    for (i, c) in chain.iter().enumerate() {
        // Names come from the server, so keep each on its own comment line.
        let line = |s: String| s.replace(['\r', '\n'], " ");
        out += &format!(
            "\n# {}: {}\n# Issued by: {}\n# Valid until: {}\n# SHA-256: {}\n{}",
            sections::chain_kind(i, c).label(),
            line(c.subject_cn()),
            line(c.issuer_cn()),
            sections::date(c.not_after),
            c.thumbprint,
            c.to_pem()
        );
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_back_as_the_same_certificates() {
        let scan = crate::export::tests::sample();
        let text = super::chain(&scan.chain);
        assert!(text.contains("# Certificate: example.com"));
        let back = ::pem::parse_many(&text).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].contents(), scan.chain[0].raw_der);
    }
}
