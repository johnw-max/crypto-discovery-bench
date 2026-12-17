struct Sample<'a> { event: &'a str, device: &'a str, identity: &'a str }
fn report(network: Sample, bound: bool, stock: Option<Sample>) -> &'static str {
    if !bound { return "check binding"; }
    match stock {
        Some(r) if r.event == network.event && r.device == network.device
                   && r.identity == network.identity => "included",
        _ => "pending"
    }
}
