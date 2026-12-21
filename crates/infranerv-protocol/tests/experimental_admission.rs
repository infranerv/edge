use infranerv_protocol::ProtocolError;
use infranerv_protocol::canonical::{
    ExperimentalAdmissionError as Error, admit_and_canonicalize_raw,
    admit_experimental_canonical_raw as admit,
};

#[test]
fn accepts_canonical_event_fixture() {
    assert_eq!(admit(include_bytes!("fixtures/v06_01.json")), Ok(()));
}

#[test]
fn empty_object_is_valid_syntax() {
    assert_eq!(admit(b"{}"), Ok(()));
}

#[test]
fn requires_object_root() {
    for raw in ["[]", "[{}]", "true", "false", "null", "0", r#""text""#] {
        assert_eq!(admit(raw.as_bytes()), Err(Error::ExpectedObject));
    }
}

// Both sides must be well-formed canonical JSON under the broader legacy limits.
fn check_boundary(at: String, over: String, expected: Error) {
    for raw in [&at, &over] {
        assert_eq!(
            admit_and_canonicalize_raw(raw.as_bytes()).unwrap(),
            raw.as_bytes()
        );
    }
    assert_eq!(admit(at.as_bytes()), Ok(()));
    assert_eq!(admit(over.as_bytes()), Err(expected));
}

#[test]
fn input_byte_limit() {
    let sized = |bytes: usize| {
        let padding = "x".repeat(bytes - r#"{"s":""}"#.len());
        format!(r#"{{"s":"{padding}"}}"#)
    };
    check_boundary(sized(65_536), sized(65_537), Error::TooLarge);
}

#[test]
fn depth_counts_root_and_containers_only() {
    let nested = |depth: usize| {
        format!(
            r#"{{"x":{}0{}}}"#,
            "[".repeat(depth - 1),
            "]".repeat(depth - 1)
        )
    };
    check_boundary(nested(24), nested(25), Error::TooDeep);
    let objects = |depth: usize| format!("{}0{}", r#"{"x":"#.repeat(depth), "}".repeat(depth));
    check_boundary(objects(24), objects(25), Error::TooDeep);
}

#[test]
fn object_member_limit() {
    let object = |n| {
        let members = (0..n)
            .map(|i| format!(r#""k{i:03}":0"#))
            .collect::<Vec<_>>();
        format!("{{{}}}", members.join(","))
    };
    check_boundary(object(128), object(129), Error::TooManyMembers);
}

fn zeros(n: usize) -> String {
    format!("[{}]", vec!["0"; n].join(","))
}

#[test]
fn array_element_limit() {
    let array = |n| format!(r#"{{"x":{}}}"#, zeros(n));
    check_boundary(array(256), array(257), Error::TooManyElements);
}

#[test]
fn aggregate_counts_containers_names_and_values() {
    // Root + 32 names + 32 arrays + 31 * 254 integers + 253 integers = 8192.
    let document = |last| {
        let members = (0..32)
            .map(|i| format!(r#""k{i:02}":{}"#, zeros(if i == 31 { last } else { 254 })))
            .collect::<Vec<_>>();
        format!("{{{}}}", members.join(","))
    };
    check_boundary(document(253), document(254), Error::TooManyTokens);
}

#[test]
fn duplicate_names_are_scoped_to_each_object() {
    assert_eq!(admit(br#"{"x":[{"a":1},{"a":2}]}"#), Ok(()));
    for raw in [r#"{"x":0,"x":1}"#, r#"{"x":[{"a":1,"a":2}]}"#] {
        assert_eq!(admit(raw.as_bytes()), Err(Error::DuplicateName));
    }
}

#[test]
fn duplicates_use_decoded_names_before_canonical_comparison() {
    for raw in [
        r#"{"abc":0,"a\u0062c":1}"#,
        r#"{"\n":0,"\u000a":1}"#,
        r#"{"𐀀":0,"\uD800\uDC00":1}"#,
    ] {
        assert_eq!(admit(raw.as_bytes()), Err(Error::DuplicateName));
    }
}

#[test]
fn invalid_utf8_and_bom() {
    assert_eq!(admit(b"{\"x\":\"\xff\"}"), Err(Error::InvalidUtf8));
    assert_eq!(
        admit(b"\xef\xbb\xbf{}"),
        Err(Error::InvalidJson { offset: 0 })
    );
}

#[test]
fn isolated_or_mismatched_surrogates() {
    for raw in [
        r#"{"s":"\ud800"}"#,
        r#"{"\udfff":0}"#,
        r#"{"s":"\ud800\u0041"}"#,
    ] {
        assert!(matches!(
            admit(raw.as_bytes()),
            Err(Error::InvalidJson { .. })
        ));
    }
}

#[test]
fn escapes_and_unescaped_controls() {
    assert_eq!(
        admit(br#"{"s":"\u0000\b\t\n\f\r\u001f\"\\/" }"#),
        Err(Error::NonCanonical)
    );
    assert_eq!(admit(br#"{"s":"\u0000\b\t\n\f\r\u001f\"\\/"}"#), Ok(()));
    for raw in [
        r#"{"x":"\q"}"#,
        r#"{"x":"\u00g0"}"#,
        "{\"x\":\"\n\"}",
        "{\"x\":\"\0\"}",
    ] {
        assert!(matches!(
            admit(raw.as_bytes()),
            Err(Error::InvalidJson { .. })
        ));
    }
}

#[test]
fn small_integer_range() {
    assert_eq!(admit(br#"{"n":[0,2147483647]}"#), Ok(()));
    assert_eq!(admit(br#"{"n":2147483648}"#), Err(Error::InvalidNumber));
    assert!(admit(br#"{"n":01}"#).is_err());
    assert!(admit(br#"{"n":+1}"#).is_err());
}

#[test]
fn negative_numbers_including_negative_zero() {
    for n in ["-1", "-0", "-2147483648"] {
        assert_eq!(
            admit(format!(r#"{{"n":{n}}}"#).as_bytes()),
            Err(Error::InvalidNumber)
        );
    }
}

#[test]
fn fractions_and_exponents_even_when_integral() {
    for n in ["0.5", "1.0", "1e0", "1E+2", "1e-3", "1e99999"] {
        assert_eq!(
            admit(format!(r#"{{"n":{n}}}"#).as_bytes()),
            Err(Error::InvalidNumber)
        );
    }
}

#[test]
fn oversized_integer_token_does_not_overflow() {
    let raw = format!(r#"{{"n":{}}}"#, "9".repeat(65_530));
    assert_eq!(raw.len(), 65_536);
    assert_eq!(admit(raw.as_bytes()), Err(Error::InvalidNumber));
}

#[test]
fn decimal_strings_are_untyped_text() {
    assert_eq!(
        admit(br#"{"n":["01","-0","9223372036854775808","-9223372036854775809"]}"#),
        Ok(())
    );
}

#[test]
fn utf16_order_places_u10000_before_ue000() {
    let ordered = "{\"\\u0000\":0,\"\u{10000}\":1,\"\u{e000}\":2}";
    let reversed = "{\"\u{e000}\":2,\"\u{10000}\":1}";
    assert_eq!(admit(ordered.as_bytes()), Ok(()));
    assert_eq!(admit(reversed.as_bytes()), Err(Error::NonCanonical));
}

#[test]
fn distinct_unicode_spellings_and_array_order_survive() {
    let raw = "{\"e\u{301}\":[3,1,2],\"\u{e9}\":\"e\u{301}\"}";
    assert_eq!(admit(raw.as_bytes()), Ok(()));
}

#[test]
fn noncanonical_order_whitespace_and_escapes() {
    for raw in [
        r#"{"b":1,"a":2}"#,
        r#"{"x":{"z":0,"a":1}}"#,
        " {}",
        "{}\n",
        r#"{"x": 1}"#,
        r#"{"\u0061":1}"#,
        r#"{"x":"\/"}"#,
        r#"{"x":"\u000A"}"#,
        r#"{"x":"\ud800\udc00"}"#,
    ] {
        assert_eq!(admit(raw.as_bytes()), Err(Error::NonCanonical));
    }
}

#[test]
fn trailing_bytes_and_concatenated_documents() {
    for raw in ["{}\0", "{}x", "{}{}", "{} []"] {
        assert!(matches!(
            admit(raw.as_bytes()),
            Err(Error::InvalidJson { .. })
        ));
    }
}

#[test]
fn malformed_and_truncated_documents_return_errors() {
    for raw in [
        "",
        "{",
        "{x:0}",
        r#"{"x":}"#,
        r#"{"x":true,}"#,
        r#"{"x":[1,]}"#,
        r#"{"x":nul}"#,
        r#"{"x":1.}"#,
        r#"{"x":1e+}"#,
        r#"{"x":NaN}"#,
        r#"{"x":Infinity}"#,
    ] {
        assert!(admit(raw.as_bytes()).is_err());
    }
    let document = br#"{"a":[false,null,true,{"s":"\u001f"}]}"#;
    assert_eq!(admit(document), Ok(()));
    for end in 0..document.len() {
        assert!(admit(&document[..end]).is_err());
    }
}

#[test]
fn errors_omit_sensitive_names_and_values() {
    for raw in [
        r#"{"PRIVATE_KEY":0,"PRIVATE_KEY":1}"#,
        r#"{"x":"PRIVATE_VALUE\q"}"#,
        r#"{"PRIVATE_KEY": 0}"#,
        r#"{"x":98765432109876543210}"#,
    ] {
        let error = admit(raw.as_bytes()).unwrap_err();
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains("PRIVATE_"));
            assert!(!text.contains("98765432109876543210"));
        }
        assert!(std::error::Error::source(&error).is_none());
    }
}

#[test]
fn legacy_accepts_whitespace_fractions_and_other_roots() {
    let raw = b" \n { \"x\" : 1.5 } \t";
    assert_eq!(admit_and_canonicalize_raw(raw).unwrap(), br#"{"x":1.5}"#);
    assert_eq!(
        admit_and_canonicalize_raw(b" [-2,1e1] ").unwrap(),
        b"[-2,10]"
    );
    assert!(matches!(
        admit_and_canonicalize_raw(br#"{"abc":0,"a\u0062c":1}"#),
        Err(ProtocolError::DuplicateKey(key)) if key == "abc"
    ));
}
