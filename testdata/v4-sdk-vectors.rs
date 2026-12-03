// Compiled by each workspace against its own implementation.
#[test]
fn protocol_byte_vectors() {
    for (amount, currency, valid) in [
        ("0", "USD", true),
        ("01", "USD", false),
        ("1", "X2Y", true),
        ("-1", "USD", false),
        ("1", "usd", false),
        ("1", "1AA", false),
        ("1", "AB", false),
        (&"9".repeat(78), "USD", true),
        (&"9".repeat(79), "USD", false),
        ("1", "ABCDEFGHIJKLM", false),
        ("１２", "USD", false),
    ] {
        assert_eq!(valid_money(amount, currency), valid);
    }
    for (input, expected) in [
        ("1969-12-31T23:59:59.100Z", Some("1969-12-31T23:59:59.1Z")),
        (
            "2000-02-29T00:00:00.000000001+01:00",
            Some("2000-02-28T23:00:00.000000001Z"),
        ),
        ("0001-01-01T00:00:00Z", Some("0001-01-01T00:00:00Z")),
        (
            "9999-12-31T23:59:59.999999999Z",
            Some("9999-12-31T23:59:59.999999999Z"),
        ),
        ("1900-02-29T00:00:00Z", None),
        ("2000-01-01T01:02:60Z", None),
        ("2000-01-01T00:00:00.1234567890Z", None),
    ] {
        assert_eq!(
            time::parse(input).and_then(time::format).as_deref(),
            expected
        );
    }
    assert!(!time::valid((0, 1_000_000_000)));
    assert_eq!(form::query_escape(b" +/=\xff"), "+%2B%2F%3D%FF");
    assert_eq!(form::path_escape(" $&+/:=@"), "%20$&+%2F:=@");
    for (raw, encoded, valid) in [
        ("b=x+y&a=%2b&a=%ff", "a=%2B&a=%FF&b=x+y", true),
        ("a&bad=%Zz&b=1", "a=&b=1", false),
        ("x=;&ok=1", "ok=1", false),
        ("&&x=%", "", false),
    ] {
        let (pairs, err) = form::parse_query(raw.as_bytes());
        assert_eq!(form::encode(&pairs), encoded);
        assert_eq!(err.is_none(), valid);
        assert_eq!(form::parse(raw.as_bytes()).is_some(), valid);
    }
    for (input, want) in [
        (
            r#"{ "z":[true,null],"a":"\n\u0001é" }"#,
            Some(r#"{"a":"\u000a\u0001é","z":[true,null]}"#),
        ),
        (r#"{"a":1,"\u0061":2}"#, None),
        (r#"{"x":1.0}"#, None),
        (r#"{"x":-0}"#, None),
        (r#"{"x":18446744073709551616}"#, None),
        (
            r#"{"x":18446744073709551615}"#,
            Some(r#"{"x":18446744073709551615}"#),
        ),
        ("{} x", None),
        ("[]", None),
        (r#"{"x":"\ud800"}"#, None),
        (
            r#"{"q":"\"\\\/\u001f\u007f\u2028\ud83d\ude00</"}"#,
            Some("{\"q\":\"\\\"\\\\/\\u001f\u{7f}\u{2028}\u{1f600}</\"}"),
        ),
    ] {
        assert_eq!(
            strict_canonical(input.as_bytes()).as_deref(),
            want.map(str::as_bytes),
            "{input}"
        );
    }
    for (name, want) in [
        ("merchant_1", Some("{{secret:merchant_1}}")),
        ("", None),
        ("x}", None),
        ("Merchant", None),
        ("a.b", None),
    ] {
        assert_eq!(placeholder(name).as_deref(), want);
    }
}

#[test]
fn crypto_encoding_vectors() {
    for (raw, hex, upper, standard, url) in [
        (&b""[..], "", "", "", ""),
        (b"f", "66", "66", "Zg==", "Zg"),
        (b"fo", "666f", "666F", "Zm8=", "Zm8"),
        (b"foo", "666f6f", "666F6F", "Zm9v", "Zm9v"),
        (
            &[0xfb, 0xff, 0x00, 0xaa],
            "fbff00aa",
            "FBFF00AA",
            "+/8Aqg==",
            "-_8Aqg",
        ),
    ] {
        for (format, spelling) in [
            ("hex", hex),
            ("hex-upper", upper),
            ("base64", standard),
            ("base64url", url),
        ] {
            assert_eq!(encode_bytes(format, raw), spelling.as_bytes());
            // A host credential decode requires nonempty material. Its hex decoder accepts both cases.
            if !raw.is_empty() {
                let decoder = if format == "hex-upper" { "hex" } else { format };
                assert_eq!(
                    decode_bytes(decoder, spelling.as_bytes()).as_deref(),
                    Some(raw)
                );
            }
        }
    }
    assert_eq!(decode_bytes("hex", b"aAfF"), Some(vec![0xaa, 0xff]));
    for (format, invalid) in [
        ("hex", &["0", "0x00", "0G", "ab cd"][..]),
        (
            "base64",
            &[
                "-___", " Zg==", "Zg==\n", "Zg= =", "A", "=Zg=", "Zg=", "Zg===", "Zh==", "Zm9=",
            ],
        ),
        (
            "base64url",
            &["+///", "\nZg", "Z g", "A", "Z=g", "Zh", "Zm9"],
        ),
    ] {
        for input in invalid {
            assert!(
                decode_bytes(format, input.as_bytes()).is_none(),
                "{format} {input:?}"
            );
        }
        assert!(decode_bytes(format, &[0xff]).is_none());
    }
}
