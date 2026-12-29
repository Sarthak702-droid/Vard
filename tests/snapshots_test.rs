use vard::parser::{lex_for_snapshot, parse};

#[test]
fn snapshot_lexer_blueprint_functions() {
    let src = r#"
title = "Production Gateway"
var active_connections = 0
endpoints = ["/v1/health", "/v1/charge", "/v1/telemetry"]

fn greet(user: Text, formal: Bool = false) -> Text:
    if formal:
        return "Welcome, {user}."
    "Hi {user}"
"#;
    let tokens = lex_for_snapshot(src);
    insta::assert_yaml_snapshot!("lexer_blueprint_functions", tokens);
}

#[test]
fn snapshot_parser_records_choices_when() {
    let src = r#"
record User:
    id: Int
    username: Text
    email: Text?

choice PaymentStatus:
    Pending
    Paid(receipt_id: Text)
    Failed(reason: Text)

fn process_payment(status: PaymentStatus) -> Text:
    when status:
        Pending: "Transaction awaiting authorization"
        Paid(receipt_id): "Payment finalized with receipt #{receipt_id}"
        Failed(reason): "Transaction rejected: {reason}"
"#;
    let (program, diags) = parse(src, "domain.vd");
    assert!(diags.is_empty(), "Unexpected diagnostics: {diags:?}");
    insta::assert_yaml_snapshot!("parser_records_choices_when", program);
}

#[test]
fn snapshot_parser_capability_cell() {
    let src = r#"
fn fetch_exchange_rate(currency: Text) -> Float needs net:
    response = net.get("https://api.exchange.internal/v1/{currency}")
    response.json.get_float("rate")

fn main():
    rate_task = cell allow [net], timeout 2s, retry 2:
        fetch_exchange_rate("EUR")
    when rate_task:
        Ok(rate):
            terminal.print("Current rate: {rate}")
        Broken(err):
            terminal.print("Worker failed safely: {err.message}")
"#;
    let (program, diags) = parse(src, "cell.vd");
    assert!(diags.is_empty(), "Unexpected diagnostics: {diags:?}");
    insta::assert_yaml_snapshot!("parser_capability_cell", program);
}
