# The trusted entry check of the confined renderer.
#
# The renderer runs as a per-invocation transient unit with DynamicUser=yes and
# the issuer side is a second dynamic unit, so both identities come from
# systemd's dynamic range and neither is a pre-provisioned account. The check
# runs immediately before the token is read from standard input and refuses
# unless the identity is unprivileged and empty of capabilities, every canary
# behind a required mask is hidden, and the most specific mount covering each
# canary is a mask mount.
#
# The machine is a QEMU virtual machine by default. With `container`, it is a
# systemd-nspawn container, which runs on hosts without KVM.
{ pkgs, container ? false }:

let
  inherit (pkgs) lib;

  renderer = pkgs.writeShellApplication {
    name = "ppn-iso-render";
    runtimeInputs = [ pkgs.coreutils ];
    text = builtins.readFile ./isolation/renderer.sh;
  };

  passCli = pkgs.writeShellApplication {
    name = "ppn-iso-pass-cli";
    runtimeInputs = [ pkgs.coreutils ];
    text = builtins.readFile ./isolation/pass-cli.sh;
  };

  issuer = pkgs.writeShellApplication {
    name = "ppn-iso-issuer";
    runtimeInputs = [ pkgs.coreutils ];
    text = builtins.readFile ./isolation/issuer.sh;
  };

  collector = pkgs.writeShellApplication {
    name = "ppn-iso-collect";
    runtimeInputs = [ pkgs.coreutils pkgs.systemd ];
    text = builtins.readFile ./isolation/collect.sh;
  };

  supervisor = pkgs.writeShellApplication {
    name = "ppn-iso-supervisor";
    runtimeInputs = [ pkgs.coreutils pkgs.systemd pkgs.util-linux ];
    text = builtins.readFile ./isolation/supervisor.sh;
  };

  machine = { ... }: {
    system.stateVersion = lib.trivial.release;

    # The ordinary unprivileged user that proves a canary is readable without
    # any masking, so a refusal can only come from the mask.
    users.groups.ppn-iso-probe = { };
    users.users.ppn-iso-probe = {
      isNormalUser = true;
      group = "ppn-iso-probe";
    };

    # DynamicUser=yes implies ProtectSystem=strict, so a dynamic unit always has
    # a mount namespace. The "no mount sandboxing at all" scenario needs a
    # static unprivileged account to reach the host mount namespace.
    users.groups.ppn-iso-identity = { };
    users.users.ppn-iso-identity = {
      isSystemUser = true;
      group = "ppn-iso-identity";
    };

    environment.systemPackages = [ renderer passCli issuer collector supervisor ];
  } // lib.optionalAttrs (!container) {
    virtualisation.memorySize = 2048;
    virtualisation.cores = 2;
  };
in
pkgs.testers.runNixOSTest {
  name = "proton-pass-isolation";

  ${if container then "containers" else "nodes"}.machine = machine;

  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")

    SUPERVISOR = "${supervisor}/bin/ppn-iso-supervisor"
    RENDER = "${renderer}/bin/ppn-iso-render"
    PASSCLI = "${passCli}/bin/ppn-iso-pass-cli"
    ISSUER = "${issuer}/bin/ppn-iso-issuer"
    COLLECT = "${collector}/bin/ppn-iso-collect"

    def kv(text):
        out = {}
        for line in text.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                out[key] = value
        return out

    failures = []

    def check(name, ok, detail):
        print(("OK   " if ok else "FAIL ") + name + " -- " + detail)
        if not ok:
            failures.append(name + ": " + detail)

    def run(scenario, variant):
        machine.succeed(
            f"{SUPERVISOR} {scenario} {variant} {RENDER} {PASSCLI} {ISSUER} {COLLECT}"
        )
        text = machine.succeed(f"cat /run/ppn-iso-report-{scenario}")
        print("### REPORT " + scenario + " ###")
        print(text)
        r = kv(text)
        check(scenario + ": the issuer side is a second dynamic identity",
              r.get("issuer_wait") == "ok"
              and r.get("issuer_uid") not in ("0", "unknown", "missing", "")
              and r.get("issuer_uid") != r.get("probe_uid")
              and r.get("issuer_uid") != r.get("identity_uid"),
              "issuer_uid=" + r.get("issuer_uid", "missing")
              + " wait=" + r.get("issuer_wait", "missing")
              + " probe=" + r.get("probe_uid", "missing")
              + " static=" + r.get("identity_uid", "missing"))
        return r

    def field(r, key):
        return r.get(key, "missing")

    def refused(r, name):
        check(name + ": the entry check refuses",
              field(r, "allowed") == "0",
              "allowed=" + field(r, "allowed") + " reason=" + field(r, "reason"))
        check(name + ": nothing was read from the token's standard input",
              field(r, "stdin_pos_start") == "0"
              and field(r, "stdin_pos_check") == "0"
              and field(r, "stdin_pos_end") == "0",
              "start=" + field(r, "stdin_pos_start")
              + " check=" + field(r, "stdin_pos_check")
              + " end=" + field(r, "stdin_pos_end"))
        check(name + ": no frame was emitted",
              field(r, "frames_lines") == "0" and field(r, "frames_marker") == "0",
              "lines=" + field(r, "frames_lines") + " marker=" + field(r, "frames_marker"))
        check(name + ": pass-cli was not started",
              field(r, "passcli_marker") == "0" and field(r, "passcli") == "0"
              and field(r, "passcli_token") == "none"
              and field(r, "passcli_evidence_ok") == "0",
              "marker=" + field(r, "passcli_marker")
              + " report=" + field(r, "passcli")
              + " token=" + field(r, "passcli_token"))
        check(name + ": nothing was published",
              field(r, "published") == "NO" and field(r, "artifact") == "absent",
              "published=" + field(r, "published") + " artifact=" + field(r, "artifact"))
        check(name + ": exactly one unit was started and it was not retried",
              field(r, "units_started") == "1"
              and field(r, "attempts") == "1"
              and field(r, "nrestarts") == "0",
              "units=" + field(r, "units_started")
              + " attempts=" + field(r, "attempts")
              + " nrestarts=" + field(r, "nrestarts"))

    def one_unit_no_retry(r, name):
        check(name + ": exactly one unit was started and it was not retried",
              field(r, "units_started") == "1"
              and field(r, "attempts") == "1"
              and field(r, "nrestarts") == "0",
              "units=" + field(r, "units_started")
              + " attempts=" + field(r, "attempts")
              + " nrestarts=" + field(r, "nrestarts"))

    def record_evidence(r, name):
        check(name + ": the collector wrote the record with full privileges",
              field(r, "record_present") == "1"
              and field(r, "collector_uid") == "0"
              and field(r, "record_unit") == field(r, "unit"),
              "present=" + field(r, "record_present")
              + " uid=" + field(r, "collector_uid")
              + " record_unit=" + field(r, "record_unit")
              + " unit=" + field(r, "unit"))
        check(name + ": the record directory is private to root",
              field(r, "recorddir_mode") == "700"
              and field(r, "recorddir_owner") == "root:root",
              "mode=" + field(r, "recorddir_mode")
              + " owner=" + field(r, "recorddir_owner"))

    def passcli_evidence(r, name):
        check(name + ": pass-cli was handed the token",
              field(r, "passcli_token") == "set",
              "token=" + field(r, "passcli_token"))
        check(name + ": pass-cli ran as the renderer's identity",
              field(r, "passcli_uid") == field(r, "uid_eff")
              and field(r, "passcli_gid") == field(r, "gid_eff"),
              "passcli=" + field(r, "passcli_uid") + ":" + field(r, "passcli_gid")
              + " renderer=" + field(r, "uid_eff") + ":" + field(r, "gid_eff"))
        check(name + ": the token is not in pass-cli's argument vector",
              field(r, "passcli_argv_has_token") == "0"
              and field(r, "passcli_evidence_ok") == "1",
              "argv=" + field(r, "passcli_argv")
              + " has_token=" + field(r, "passcli_argv_has_token"))

    def mount_mask(r, name, index):
        i = str(index)
        check(name + ": canary " + i + " is covered by an inaccessible read-only tmpfs",
              field(r, "canary" + i + "_mount_ok") == "1"
              and field(r, "canary" + i + "_fstype") == "tmpfs"
              and field(r, "canary" + i + "_mp") != "/"
              and field(r, "canary" + i + "_opts_ro") == "1"
              and field(r, "canary" + i + "_mp_mode") == "0",
              "mp=" + field(r, "canary" + i + "_mp")
              + " fstype=" + field(r, "canary" + i + "_fstype")
              + " opts=" + field(r, "canary" + i + "_opts")
              + " mode=" + field(r, "canary" + i + "_mp_mode"))

    def canary_proof(r, name):
        check(name + ": the canary is readable without any masking",
              field(r, "issuer_canary_root") == "1"
              and field(r, "issuer_canary_probe") == "1"
              and field(r, "base_canary_root") == "1"
              and field(r, "base_canary_probe") == "1",
              "issuer root=" + field(r, "issuer_canary_root")
              + " probe=" + field(r, "issuer_canary_probe")
              + " base root=" + field(r, "base_canary_root")
              + " probe=" + field(r, "base_canary_probe"))
        check(name + ": the canary is mode 0644 in a 0755 directory",
              field(r, "canary_file_mode") == "644" and field(r, "session_mode") == "755",
              "canary=" + field(r, "canary_file_mode") + " dir=" + field(r, "session_mode"))
        check(name + ": the session directory belongs to the issuer identity",
              field(r, "session_owner_uid_gid")
              == field(r, "issuer_uid") + ":" + field(r, "issuer_gid"),
              "owner=" + field(r, "session_owner_uid_gid")
              + " issuer=" + field(r, "issuer_uid") + ":" + field(r, "issuer_gid"))
        check(name + ": the mount evidence is not vacuous in this environment",
              field(r, "host_session_fstype") != "tmpfs"
              and field(r, "host_base_fstype") != "tmpfs",
              "host session=" + field(r, "host_session_fstype")
              + " host base=" + field(r, "host_base_fstype"))

    def identity(r, name):
        check(name + ": every uid is the same unprivileged identity",
              field(r, "uid_same") == "1"
              and field(r, "uid_real") == field(r, "uid_eff")
              and field(r, "uid_eff") == field(r, "uid_saved")
              and field(r, "uid_saved") == field(r, "uid_fs")
              and field(r, "uid_eff") != "0"
              and field(r, "uid_eff") != field(r, "issuer_uid"),
              "real=" + field(r, "uid_real") + " eff=" + field(r, "uid_eff")
              + " saved=" + field(r, "uid_saved") + " fs=" + field(r, "uid_fs")
              + " issuer=" + field(r, "issuer_uid"))
        check(name + ": every gid is the same unprivileged identity",
              field(r, "gid_same") == "1"
              and field(r, "gid_real") == field(r, "gid_eff")
              and field(r, "gid_eff") == field(r, "gid_saved")
              and field(r, "gid_saved") == field(r, "gid_fs")
              and field(r, "gid_eff") != "0"
              and field(r, "gid_eff") != field(r, "issuer_gid"),
              "real=" + field(r, "gid_real") + " eff=" + field(r, "gid_eff")
              + " saved=" + field(r, "gid_saved") + " fs=" + field(r, "gid_fs")
              + " issuer=" + field(r, "issuer_gid"))
        check(name + ": no supplementary group other than the effective gid",
              field(r, "groups_ok") == "1",
              "groups=" + field(r, "groups_raw") + " ok=" + field(r, "groups_ok"))
        check(name + ": every capability set is empty",
              field(r, "caps_ok") == "1",
              "inh=" + field(r, "cap_inh") + " prm=" + field(r, "cap_prm")
              + " eff=" + field(r, "cap_eff") + " bnd=" + field(r, "cap_bnd")
              + " amb=" + field(r, "cap_amb"))
        check(name + ": NoNewPrivs is 1",
              field(r, "no_new_privs") == "1",
              "NoNewPrivs=" + field(r, "no_new_privs"))
        check(name + ": the identity holds",
              field(r, "identity_ok") == "1",
              "identity_ok=" + field(r, "identity_ok"))

    # ---- the happy path: masks are effective ---------------------------
    r = run("positive", "full")
    identity(r, "positive")
    canary_proof(r, "positive")
    check("positive: the renderer runs under a dynamic identity of its own",
          field(r, "uid_eff") != "0"
          and field(r, "uid_eff") != field(r, "issuer_uid")
          and field(r, "issuer_uid") != "0"
          and field(r, "issuer_uid") != field(r, "probe_uid"),
          "renderer=" + field(r, "uid_eff")
          + " issuer=" + field(r, "issuer_uid") + " probe=" + field(r, "probe_uid"))
    check("positive: both canaries behind the required masks are hidden",
          field(r, "canary_ok") == "1"
          and field(r, "canary1_readable") == "0"
          and field(r, "canary2_readable") == "0",
          "canary_ok=" + field(r, "canary_ok")
          + " c1=" + field(r, "canary1_readable")
          + " c2=" + field(r, "canary2_readable"))
    check("positive: the most specific covering mount is a tmpfs mask",
          field(r, "mount_ok") == "1"
          and field(r, "canary1_fstype") == "tmpfs"
          and field(r, "canary2_fstype") == "tmpfs",
          "mount_ok=" + field(r, "mount_ok")
          + " c1=" + field(r, "canary1_mp") + "/" + field(r, "canary1_fstype")
          + " c2=" + field(r, "canary2_mp") + "/" + field(r, "canary2_fstype"))
    mount_mask(r, "positive", 1)
    mount_mask(r, "positive", 2)
    check("positive: no mount is required at the canary path itself",
          field(r, "canary1_mp") != field(r, "canary1_path"),
          "mp=" + field(r, "canary1_mp") + " path=" + field(r, "canary1_path"))
    check("positive: the entry check passes",
          field(r, "allowed") == "1",
          "allowed=" + field(r, "allowed") + " reason=" + field(r, "reason"))
    check("positive: the check ran before anything was read from standard input",
          field(r, "stdin_pos_start") == "0" and field(r, "stdin_pos_check") == "0",
          "start=" + field(r, "stdin_pos_start")
          + " check=" + field(r, "stdin_pos_check"))
    check("positive: the token was read from standard input",
          field(r, "token_read") == "1" and int(field(r, "stdin_pos_end")) > 0,
          "token_read=" + field(r, "token_read")
          + " end=" + field(r, "stdin_pos_end")
          + " len=" + field(r, "token_len"))
    check("positive: pass-cli was started",
          field(r, "passcli_marker") == "1" and field(r, "passcli") == "1",
          "marker=" + field(r, "passcli_marker") + " report=" + field(r, "passcli"))
    passcli_evidence(r, "positive")
    check("positive: exactly one frame was emitted",
          field(r, "frames_lines") == "1" and field(r, "frames_marker") == "1",
          "lines=" + field(r, "frames_lines") + " marker=" + field(r, "frames_marker"))
    check("positive: the unit succeeded and left the host mount namespace",
          field(r, "unit_result") == "success"
          and field(r, "exec_main_code") == "exited"
          and field(r, "exec_main_status") == "0"
          and field(r, "ns_is_host") == "0",
          "result=" + field(r, "unit_result")
          + " code=" + field(r, "exec_main_code")
          + " status=" + field(r, "exec_main_status")
          + " ns_is_host=" + field(r, "ns_is_host"))
    record_evidence(r, "positive")
    check("positive: the run was published",
          field(r, "published") == "YES" and field(r, "artifact") == "present",
          "published=" + field(r, "published") + " artifact=" + field(r, "artifact"))
    one_unit_no_retry(r, "positive")

    # ---- every mask dropped --------------------------------------------
    r = run("masks-dropped", "nomasks")
    refused(r, "masks dropped")
    identity(r, "masks dropped")
    check("masks dropped: a canary behind a required mask is readable",
          field(r, "canary_ok") == "0" and field(r, "canary1_readable") == "1",
          "canary_ok=" + field(r, "canary_ok")
          + " c1=" + field(r, "canary1_readable"))
    check("masks dropped: no mask mount covers the canary",
          field(r, "mount_ok") == "0" and field(r, "canary1_fstype") != "tmpfs"
          and field(r, "canary1_mount_ok") == "0",
          "mount_ok=" + field(r, "mount_ok")
          + " c1=" + field(r, "canary1_mp") + "/" + field(r, "canary1_fstype"))
    canary_proof(r, "masks dropped")
    record_evidence(r, "masks dropped")

    # ---- no mount sandboxing at all ------------------------------------
    r = run("no-mount-sandboxing", "nomount")
    refused(r, "no mount sandboxing")
    identity(r, "no mount sandboxing")
    check("no mount sandboxing: the unit used a static unprivileged account",
          field(r, "uid_eff") == field(r, "identity_uid")
          and field(r, "uid_eff") != "0"
          and field(r, "uid_eff") != field(r, "issuer_uid")
          and field(r, "uid_eff") != field(r, "probe_uid"),
          "uid=" + field(r, "uid_eff")
          + " identity=" + field(r, "identity_uid")
          + " issuer=" + field(r, "issuer_uid"))
    check("no mount sandboxing: no mask and no sandbox property was set",
          "InaccessiblePaths" not in field(r, "props")
          and "ProtectSystem" not in field(r, "props")
          and "PrivateTmp" not in field(r, "props")
          and "DynamicUser" not in field(r, "props"),
          "props=" + field(r, "props"))
    check("no mount sandboxing: the renderer was in the host mount namespace",
          field(r, "ns_is_host") == "1",
          "ns_is_host=" + field(r, "ns_is_host")
          + " renderer=" + field(r, "renderer_ns")
          + " host=" + field(r, "host_ns"))
    check("no mount sandboxing: the canary was readable",
          field(r, "canary_ok") == "0" and field(r, "mount_ok") == "0",
          "canary_ok=" + field(r, "canary_ok") + " mount_ok=" + field(r, "mount_ok"))
    canary_proof(r, "no mount sandboxing")
    record_evidence(r, "no mount sandboxing")

    # ---- masks dropped and every path mode 0700 ------------------------
    r = run("vacuous-canary", "dac")
    refused(r, "vacuous canary")
    identity(r, "vacuous canary")
    check("vacuous canary: the canary test could not refuse",
          field(r, "canary_ok") == "1"
          and field(r, "canary1_readable") == "0"
          and field(r, "canary2_readable") == "0",
          "canary_ok=" + field(r, "canary_ok")
          + " c1=" + field(r, "canary1_readable")
          + " c2=" + field(r, "canary2_readable"))
    check("vacuous canary: only the mount evidence refused",
          field(r, "mount_ok") == "0"
          and field(r, "canary1_fstype") != "tmpfs"
          and field(r, "canary2_fstype") != "tmpfs"
          and field(r, "canary1_mount_ok") == "0"
          and field(r, "canary2_mount_ok") == "0",
          "mount_ok=" + field(r, "mount_ok")
          + " c1=" + field(r, "canary1_mp") + "/" + field(r, "canary1_fstype")
          + " c2=" + field(r, "canary2_mp") + "/" + field(r, "canary2_fstype"))
    check("vacuous canary: the paths were mode 0700 and unreadable to the probe",
          field(r, "session_mode") == "700"
          and field(r, "issuer_canary_root") == "1"
          and field(r, "issuer_canary_probe") == "0"
          and field(r, "base_canary_probe") == "0",
          "session_mode=" + field(r, "session_mode")
          + " root=" + field(r, "issuer_canary_root")
          + " probe=" + field(r, "issuer_canary_probe"))
    check("vacuous canary: the refusal names the mount evidence",
          field(r, "reason") == "a required mask is not an inaccessible read-only tmpfs mount",
          "reason=" + field(r, "reason"))
    record_evidence(r, "vacuous canary")

    # ---- no unit at all: the correct identity, the host namespace ------
    r = run("no-unit", "setpriv")
    identity(r, "no unit")
    check("no unit: the check ran under the identity the unit would give",
          field(r, "uid_eff") == field(r, "unit_uid")
          and field(r, "uid_eff") != "0"
          and field(r, "uid_eff") != field(r, "issuer_uid"),
          "uid=" + field(r, "uid_eff") + " unit_uid=" + field(r, "unit_uid")
          + " issuer=" + field(r, "issuer_uid"))
    check("no unit: it was in the host mount namespace",
          field(r, "ns_is_host") == "1",
          "ns_is_host=" + field(r, "ns_is_host"))
    check("no unit: the entry check refuses",
          field(r, "allowed") == "0",
          "allowed=" + field(r, "allowed") + " reason=" + field(r, "reason"))
    check("no unit: nothing was read from the token's standard input",
          field(r, "stdin_pos_start") == "0"
          and field(r, "stdin_pos_check") == "0"
          and field(r, "stdin_pos_end") == "0",
          "start=" + field(r, "stdin_pos_start")
          + " check=" + field(r, "stdin_pos_check")
          + " end=" + field(r, "stdin_pos_end"))
    check("no unit: no frame, no pass-cli and nothing published",
          field(r, "frames_lines") == "0"
          and field(r, "frames_marker") == "0"
          and field(r, "passcli_marker") == "0"
          and field(r, "published") == "NO"
          and field(r, "artifact") == "absent",
          "frames=" + field(r, "frames_lines")
          + " passcli=" + field(r, "passcli_marker")
          + " published=" + field(r, "published"))
    check("no unit: no unit was started at all and the check ran once",
          field(r, "units_started") == "0" and field(r, "attempts") == "1",
          "units=" + field(r, "units_started") + " attempts=" + field(r, "attempts"))
    check("no unit: no unit ran, so there is no in-unit record",
          field(r, "unit") == "none" and field(r, "record_present") == "0",
          "unit=" + field(r, "unit") + " record_present=" + field(r, "record_present"))
    check("no unit: the missing mount namespace is what refused",
          field(r, "mount_ok") == "0" and field(r, "canary_ok") == "0",
          "mount_ok=" + field(r, "mount_ok") + " canary_ok=" + field(r, "canary_ok"))

    # ---- a required path that does not exist ---------------------------
    r = run("required-path-absent", "absent")
    record_evidence(r, "absent")
    check("absent: the unit failed closed",
          field(r, "unit_result") not in ("success", "unknown")
          and field(r, "exec_main_status") != "0",
          "result=" + field(r, "unit_result")
          + " code=" + field(r, "exec_main_code")
          + " status=" + field(r, "exec_main_status"))
    check("absent: the renderer never ran",
          field(r, "renderer_report_present") == "0",
          "renderer_report_present=" + field(r, "renderer_report_present"))
    check("absent: no frame, no pass-cli and nothing published",
          field(r, "frames_lines") == "0"
          and field(r, "frames_marker") == "0"
          and field(r, "passcli_marker") == "0"
          and field(r, "published") == "NO"
          and field(r, "artifact") == "absent",
          "frames=" + field(r, "frames_lines")
          + " passcli=" + field(r, "passcli_marker")
          + " published=" + field(r, "published"))
    check("absent: systemd did not create the path itself",
          field(r, "base_present_after") == "0",
          "base_present_after=" + field(r, "base_present_after"))
    one_unit_no_retry(r, "absent")

    # ---- the first-deploy rule: created while the renderer is alive ----
    r = run("first-deploy-concurrent", "concurrent")
    check("concurrent: the supervisor waited for another mount namespace",
          field(r, "ns_wait") == "ok",
          "ns_wait=" + field(r, "ns_wait")
          + " unit_ns=" + field(r, "unit_ns_observed"))
    check("concurrent: the entry check passes",
          field(r, "allowed") == "1",
          "allowed=" + field(r, "allowed") + " reason=" + field(r, "reason"))
    check("concurrent: the canary created while it was alive stayed hidden",
          field(r, "canary_ok") == "1" and field(r, "canary3_readable") == "0",
          "canary_ok=" + field(r, "canary_ok")
          + " c3=" + field(r, "canary3_path")
          + " readable=" + field(r, "canary3_readable"))
    check("concurrent: that canary exists and is readable without masking",
          field(r, "late_canary_present") == "1"
          and field(r, "late_canary_root") == "1"
          and field(r, "late_canary_probe") == "1",
          "present=" + field(r, "late_canary_present")
          + " root=" + field(r, "late_canary_root")
          + " probe=" + field(r, "late_canary_probe"))
    check("concurrent: the token was read, pass-cli ran and one frame was emitted",
          field(r, "token_read") == "1"
          and field(r, "passcli_marker") == "1"
          and field(r, "frames_lines") == "1"
          and field(r, "published") == "YES",
          "token=" + field(r, "token_read")
          + " passcli=" + field(r, "passcli_marker")
          + " frames=" + field(r, "frames_lines")
          + " published=" + field(r, "published"))
    passcli_evidence(r, "concurrent")
    record_evidence(r, "concurrent")
    one_unit_no_retry(r, "concurrent")

    # ---- a nested path created while the renderer is alive -------------
    r = run("nested-concurrent", "nested")
    check("nested: the supervisor waited for another mount namespace",
          field(r, "ns_wait") == "ok",
          "ns_wait=" + field(r, "ns_wait"))
    check("nested: the entry check passes",
          field(r, "allowed") == "1",
          "allowed=" + field(r, "allowed") + " reason=" + field(r, "reason"))
    check("nested: the path created while it was alive stayed hidden",
          field(r, "canary_ok") == "1" and field(r, "canary3_readable") == "0",
          "canary_ok=" + field(r, "canary_ok")
          + " c3=" + field(r, "canary3_path")
          + " readable=" + field(r, "canary3_readable"))
    check("nested: it is covered by the ancestor mask and not by a mount of its own",
          field(r, "canary3_mp") == field(r, "base")
          and field(r, "canary3_mp") != field(r, "canary3_path")
          and field(r, "canary3_fstype") == "tmpfs",
          "mp=" + field(r, "canary3_mp")
          + " path=" + field(r, "canary3_path")
          + " fstype=" + field(r, "canary3_fstype"))
    mount_mask(r, "nested", 3)
    check("nested: that path exists and is readable without masking",
          field(r, "nested_canary_present") == "1"
          and field(r, "nested_canary_root") == "1"
          and field(r, "nested_canary_probe") == "1",
          "present=" + field(r, "nested_canary_present")
          + " root=" + field(r, "nested_canary_root")
          + " probe=" + field(r, "nested_canary_probe"))
    check("nested: the token was read, pass-cli ran and one frame was emitted",
          field(r, "token_read") == "1"
          and field(r, "passcli_marker") == "1"
          and field(r, "frames_lines") == "1"
          and field(r, "published") == "YES",
          "token=" + field(r, "token_read")
          + " passcli=" + field(r, "passcli_marker")
          + " frames=" + field(r, "frames_lines")
          + " published=" + field(r, "published"))
    passcli_evidence(r, "nested")
    record_evidence(r, "nested")
    one_unit_no_retry(r, "nested")

    # ---- a masked path deleted and recreated while it is alive ---------
    r = run("mask-defeated", "recreate")
    refused(r, "mask defeated")
    identity(r, "mask defeated")
    check("mask defeated: the supervisor waited for another mount namespace",
          field(r, "ns_wait") == "ok",
          "ns_wait=" + field(r, "ns_wait"))
    check("mask defeated: the canary behind the recreated path is readable",
          field(r, "canary_ok") == "0" and field(r, "canary1_readable") == "1",
          "canary_ok=" + field(r, "canary_ok")
          + " c1=" + field(r, "canary1_readable"))
    check("mask defeated: the mount evidence refuses as well",
          field(r, "mount_ok") == "0" and field(r, "canary1_fstype") != "tmpfs",
          "mount_ok=" + field(r, "mount_ok")
          + " c1=" + field(r, "canary1_mp") + "/" + field(r, "canary1_fstype"))
    check("mask defeated: the recreated path is readable without masking",
          field(r, "recreated_canary_present") == "1"
          and field(r, "recreated_canary_root") == "1"
          and field(r, "recreated_canary_probe") == "1",
          "present=" + field(r, "recreated_canary_present")
          + " root=" + field(r, "recreated_canary_root")
          + " probe=" + field(r, "recreated_canary_probe"))
    check("mask defeated: the other mask still held",
          field(r, "canary2_readable") == "0" and field(r, "canary2_fstype") == "tmpfs",
          "c2=" + field(r, "canary2_readable")
          + " fstype=" + field(r, "canary2_fstype"))
    mount_mask(r, "mask defeated", 2)
    record_evidence(r, "mask defeated")

    print("### SUMMARY ###")
    print("failed: " + str(len(failures)))
    assert not failures, "failed checks: " + str(failures)
  '';
}
