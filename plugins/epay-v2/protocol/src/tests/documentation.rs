const README: &str = include_str!("../../../README.md");

fn section(heading: &str) -> &str {
    README
        .split_once(heading)
        .expect("required README section")
        .1
        .split("\n## ")
        .next()
        .unwrap()
}

#[test]
fn readme_attributes_each_wire_field_and_behavior() {
    assert_eq!(README.lines().next(), Some("# EPay V2"));
    let rows: Vec<_> = section("## Provenance\n")
        .lines()
        .filter(|line| line.starts_with('|'))
        .skip(2)
        .map(|line| {
            let cells: Vec<_> = line.trim_matches('|').split('|').map(str::trim).collect();
            assert_eq!(cells.len(), 3, "{line}");
            if cells[0] == "Notification signing field set" {
                assert_eq!(cells[1], "simulator convention");
            }
            assert!(
                matches!(
                    cells[1],
                    "backend" | "recalled" | "unmeasured" | "simulator convention"
                ),
                "{line}"
            );
            assert!(!cells[2].is_empty(), "{line}");
            cells[0]
        })
        .collect();
    for (context, fields) in [
        ("Request", &["canonical string", "Base64"][..]),
        ("Response", &["signing members", "number spelling"]),
        ("Synchronous", &["timestamp window"]),
        ("Unsigned", &["`code:-1`"]),
        ("Create", &["`pay_type`"]),
        (
            "Payment query",
            &[
                "`trade_no`",
                "`out_trade_no`",
                "`status`",
                "`money`",
                "`refundmoney`",
                "`endtime`",
                "`pid`",
            ],
        ),
        (
            "Refund",
            &[
                "`refund_no`",
                "`out_refund_no`",
                "`money`",
                "`reducemoney`",
                "`status`",
            ],
        ),
        (
            "Notification",
            &[
                "signing field set",
                "`pid`",
                "`trade_no`",
                "`out_trade_no`",
                "`api_trade_no`",
                "`type`",
                "`trade_status`",
                "`addtime`",
                "`endtime`",
                "`name`",
                "`money`",
                "`param`",
                "`buyer`",
                "`timestamp`",
                "`sign_type`",
                "`sign`",
                "`success`",
            ],
        ),
    ] {
        for field in fields {
            assert!(
                rows.iter()
                    .any(|row| row.starts_with(context) && row.contains(field)),
                "{context} {field}"
            );
        }
    }
}

#[test]
fn readme_records_reasons_for_replay_and_optional_pid() {
    let gaps = section("## Known gaps\n");
    for terms in [
        &[
            "notification",
            "300",
            "resend",
            "same",
            "idempotent",
            "query",
        ][..],
        &["omit", "`pid`", "TLS", "order number"],
    ] {
        assert!(
            gaps.lines()
                .any(|line| terms.iter().all(|term| line.contains(term))),
            "{terms:?}"
        );
    }
}
