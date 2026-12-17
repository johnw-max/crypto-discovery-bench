package policy

type Receipt struct { Path, Session, Profile, Device, Authority, Probe string }
func Close(r Receipt, applied map[string]string, registered map[string]string) string {
    if r.Session == "" || applied[r.Session] != r.Profile || r.Profile == "" { return "check deployment" }
    if registered[r.Session] != r.Device || r.Device == "" { return "verify device" }
    if r.Authority != "accepted" || r.Probe != "pass" { return "hold" }
    switch r.Path { case "F-11", "F-12": return "sample restored" }
    return "require joint sign-off"
}
