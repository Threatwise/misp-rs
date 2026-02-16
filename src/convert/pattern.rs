use pest_derive::Parser;
use pest::Parser;
use crate::models::attribute::Attribute;
use crate::errors::ConversionError;

#[derive(Parser)]
#[grammar = "convert/stix_pattern.pest"]
pub struct StixPatternParser;

pub fn parse_stix_pattern(pattern: &str) -> Result<Vec<Attribute>, ConversionError> {
    let pairs = StixPatternParser::parse(Rule::pattern, pattern)
        .map_err(|e| ConversionError::PatternParseError(e.to_string()))?;

    let mut attributes = Vec::new();

    for pair in pairs {
        process_pair(pair, &mut attributes);
    }

    Ok(attributes)
}

fn process_pair(pair: pest::iterators::Pair<Rule>, attributes: &mut Vec<Attribute>) {
    match pair.as_rule() {
        Rule::comparison_expression => {
            let mut inner = pair.into_inner();
            let identifier = inner.next().unwrap().as_str();
            let _op = inner.next().unwrap().as_str();
            let value = inner.next().unwrap().as_str().trim_matches('\'');

            let attr_type = match identifier {
                "ipv4-addr:value" | "ipv6-addr:value" | "network-traffic:src_ref.value" | "network-traffic:dst_ref.value" => "ip-dst",
                "domain-name:value" => "domain",
                "url:value" => "url",
                "file:name" => "filename",
                "file:hashes.MD5" | "file:hashes.'MD5'" => "md5",
                "file:hashes.SHA-1" | "file:hashes.'SHA-1'" => "sha1",
                "file:hashes.SHA-224" | "file:hashes.'SHA-224'" => "sha224",
                "file:hashes.SHA-256" | "file:hashes.'SHA-256'" => "sha256",
                "file:hashes.SHA-384" | "file:hashes.'SHA-384'" => "sha384",
                "file:hashes.SHA-512" | "file:hashes.'SHA-512'" => "sha512",
                "file:hashes.ssdeep" | "file:hashes.'ssdeep'" => "ssdeep",
                "email-addr:value" => "email-dst",
                "network-traffic:dst_port" => "port",
                "windows-registry-key:key" => "regkey",
                "network-traffic:protocols[*]" => "layer4-protocol",
                "user-agent:value" => "user-agent",
                "mac-addr:value" => "mac-address",
                _ => "other",
            };

            attributes.push(Attribute {
                r#type: attr_type.to_string(),
                value: value.to_string(),
                ..Default::default()
            });
        }
        Rule::observation_expression => {
            // Handle qualifiers if needed, for now just recurse
            for inner in pair.into_inner() {
                process_pair(inner, attributes);
            }
        }
        Rule::qualifier => {
            // Qualifiers might add metadata to attributes, but for now we just skip
        }
        _ => {
            for inner in pair.into_inner() {
                process_pair(inner, attributes);
            }
        }
    }
}
