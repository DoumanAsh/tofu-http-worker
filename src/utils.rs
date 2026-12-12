#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct UserAgent<'a> {
    pub name: &'a str,
    pub version: &'a str,
}

impl<'a> UserAgent<'a> {
    pub fn try_new(version: &'a str) -> Option<Self> {
        version.split_once('/').map(|(name, version)| Self {
            name,
            version
        })
    }

    pub fn parse_header(header: &'a str) -> Option<Self> {
        const SUPPORTED_CLI: &[&str] = &[
            "opentofu",
            "terraform",
        ];
        header.split_whitespace().filter_map(Self::try_new).find(|&agent| SUPPORTED_CLI.iter().any(|expected| expected.eq_ignore_ascii_case(agent.name)))
    }
}

pub fn generate_hmac(auth: &str, secret: impl AsRef<str>) -> Option<(String, [u8; 32])> {
    let mut auth_buffer = [0u8; 1024];
    if let Some((prefix, value)) = auth.split_once(|ch: char| ch.is_whitespace()) {
        if !prefix.eq_ignore_ascii_case("basic") {
            return None;
        }

        if let Some(auth) = based64::STANDARD_CODEC.decode_to(value.trim().as_bytes(), &mut auth_buffer).and_then(|size| core::str::from_utf8(&auth_buffer[..size]).ok()) {
            if let Some((user, token)) = auth.split_once(':') {
                let hmac = lhash::hmac::<lhash::Sha256>(token.as_bytes(), secret.as_ref().as_bytes());
                return Some((user.to_owned(), hmac))
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_parse_user_agent() {
        let input = [
            (
                Some(UserAgent {
                    name: "Terraform",
                    version: "1.9.0",
                }),
                "APN/1.0 HashiCorp/1.0 Terraform/1.9.0 (+https://www.terraform.io) terraform-provider-aws/5.82.2 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.32.0"
            ),
            (
                Some(UserAgent {
                    name: "OpenTofu",
                    version: "1.9.0",
                }),
                "OpenTofu/1.9.0 (+https://opentofu.org)"
            ),
            (
                None,
                "LOLKA/1.9.0 (+https://opentofu.org)"
            ),
        ];

        for (expected, input) in input {
            assert_eq!(expected, UserAgent::parse_header(input));
        }
    }
    #[test]
    fn should_generate_hmac() {
        const USER: &str = "tofu-douman-test";
        const TOKEN: &str = "1";

        let secret = r#"1"#;
        let auth = format!("{USER}:{TOKEN}");
        let encoded = based64::STANDARD_CODEC.encode_into_string(auth.as_bytes());

        let (user, hmac) = generate_hmac(&format!("basic {encoded}"), secret).expect("generate");
        assert_eq!(user, user);
        assert_eq!(hmac, [111, 246, 206, 237, 177, 193, 0, 38, 104, 73, 215, 228, 225, 52, 73, 201, 141, 28, 152, 229, 105, 153, 79, 141, 219, 254, 123, 82, 231, 128, 222, 173]);
    }
}
