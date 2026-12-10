# The trusted entry check of the confined renderer.
#
# The renderer runs as a per-invocation transient unit with DynamicUser=yes and
# the issuer side is a second dynamic unit, so both identities come from
# systemd's dynamic range and neither is a pre-provisioned account. The check
# runs immediately before the token is read from standard input and refuses
# unless the identity is unprivileged and empty of capabilities, every canary
# behind a required mask is hidden, and the mount the kernel resolves for each
# canary is a mask mount.
#
# Every key the supervisor copies out of the renderer's own report is prefixed
# with renderer_, so a line the renderer writes can never stand in for a field
# the supervisor computed: the record the unit's collector wrote with full
# privileges and the published artefact are what the verdict rests on.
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
        dupes = set()
        for line in text.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                if key in out:
                    dupes.add(key)
                out[key] = value
        # A key that appears twice is not evidence: the last line would win and
        # the first one would be invisible.
        for key in dupes:
            out[key] = "DUPLICATE"
        return out, sorted(dupes)

    failures = []

    def check(name, ok, detail):
        print(("OK   " if ok else "FAIL ") + name + " -- " + detail)
        if not ok:
            failures.append(name + ": " + detail)

    def run(scenario, variant):
        machine.succeed(
            f"{SUPERVISOR} {scenario} {variant} {RENDER} {PASSCLI} {ISSUER} {COLLECT}"
            " 2> /run/ppn-iso-supervisor-stderr"
        )
        err = machine.succeed("cat /run/ppn-iso-supervisor-stderr")
        check(scenario + ": the supervisor wrote nothing to standard error",
              err.strip() == "",
              "stderr=" + err.strip())
        text = machine.succeed(f"cat /run/ppn-iso-report-{scenario}")
        print("### REPORT " + scenario + " ###")
        print(text)
        r, dupes = kv(text)
        check(scenario + ": no key of the report appears twice",
              not dupes,
              "dupes=" + str(dupes))
        check(scenario + ": no file the renderer can leave behind holds the token",
              field(r, "out_token_leak") == "0",
              "leak=" + field(r, "out_token_leak") + " file=" + field(r, "out_token_file"))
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

    def rfield(r, key):
        # Every key copied out of the renderer's own report carries the prefix,
        # so nothing the renderer writes can stand in for a supervisor field.
        return r.get("renderer_" + key, "missing")

    def refused(r, name):
        check(name + ": the entry check refuses",
              rfield(r, "allowed") == "0",
              "allowed=" + rfield(r, "allowed") + " reason=" + rfield(r, "reason"))
        check(name + ": nothing was read from the token's standard input",
              rfield(r, "stdin_pos_start") == "0"
              and rfield(r, "stdin_pos_check") == "0"
              and rfield(r, "stdin_pos_end") == "0",
              "start=" + rfield(r, "stdin_pos_start")
              + " check=" + rfield(r, "stdin_pos_check")
              + " end=" + rfield(r, "stdin_pos_end"))
        check(name + ": no frame was emitted",
              field(r, "frames_lines") == "0" and field(r, "frames_marker") == "0",
              "lines=" + field(r, "frames_lines") + " marker=" + field(r, "frames_marker"))
        check(name + ": pass-cli was not started",
              field(r, "passcli_marker") == "0" and rfield(r, "passcli") == "0"
              and field(r, "passcli_token") == "none"
              and field(r, "passcli_evidence_ok") == "0",
              "marker=" + field(r, "passcli_marker")
              + " report=" + rfield(r, "passcli")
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
        check(name + ": no key of the record appears twice",
              field(r, "record_duplicate_keys") == "0",
              "dupes=" + field(r, "record_duplicate_keys"))

    def passcli_evidence(r, name):
        check(name + ": pass-cli was handed the token the supervisor wrote",
              field(r, "passcli_token") == "set"
              and field(r, "passcli_token_digest") == field(r, "expected_token_digest"),
              "token=" + field(r, "passcli_token")
              + " digest=" + field(r, "passcli_token_digest")
              + " expected=" + field(r, "expected_token_digest"))
        check(name + ": pass-cli ran as the renderer's identity",
              field(r, "passcli_uid") == rfield(r, "uid_eff")
              and field(r, "passcli_gid") == rfield(r, "gid_eff"),
              "passcli=" + field(r, "passcli_uid") + ":" + field(r, "passcli_gid")
              + " renderer=" + rfield(r, "uid_eff") + ":" + rfield(r, "gid_eff"))
        check(name + ": the token is not in pass-cli's argument vector",
              field(r, "passcli_argv_has_token") == "0"
              and field(r, "passcli_record_has_token") == "0"
              and field(r, "passcli_duplicate_keys") == "0"
              and field(r, "passcli_evidence_ok") == "1",
              "argv=" + field(r, "passcli_argv")
              + " has_token=" + field(r, "passcli_argv_has_token")
              + " record_has_token=" + field(r, "passcli_record_has_token")
              + " dupes=" + field(r, "passcli_duplicate_keys"))
        check(name + ": the argument vector was recorded so that it cannot be spoofed",
              field(r, "passcli_argv_hex") not in ("missing", "none", "")
              and "\n" not in field(r, "passcli_argv_hex"),
              "hex=" + field(r, "passcli_argv_hex"))

    def mount_mask(r, name, index):
        i = str(index)
        check(name + ": canary " + i + " is covered by an inaccessible read-only tmpfs",
              rfield(r, "canary" + i + "_mount_ok") == "1"
              and rfield(r, "canary" + i + "_fstype") == "tmpfs"
              and rfield(r, "canary" + i + "_mp") != "/"
              and rfield(r, "canary" + i + "_opts_ro") == "1"
              and rfield(r, "canary" + i + "_mp_mode") == "0",
              "mp=" + rfield(r, "canary" + i + "_mp")
              + " fstype=" + rfield(r, "canary" + i + "_fstype")
              + " opts=" + rfield(r, "canary" + i + "_opts")
              + " mode=" + rfield(r, "canary" + i + "_mp_mode"))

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
              rfield(r, "uid_same") == "1"
              and rfield(r, "uid_real") == rfield(r, "uid_eff")
              and rfield(r, "uid_eff") == rfield(r, "uid_saved")
              and rfield(r, "uid_saved") == rfield(r, "uid_fs")
              and rfield(r, "uid_eff") != "0"
              and rfield(r, "uid_eff") != field(r, "issuer_uid"),
              "real=" + rfield(r, "uid_real") + " eff=" + rfield(r, "uid_eff")
              + " saved=" + rfield(r, "uid_saved") + " fs=" + rfield(r, "uid_fs")
              + " issuer=" + field(r, "issuer_uid"))
        check(name + ": every gid is the same unprivileged identity",
              rfield(r, "gid_same") == "1"
              and rfield(r, "gid_real") == rfield(r, "gid_eff")
              and rfield(r, "gid_eff") == rfield(r, "gid_saved")
              and rfield(r, "gid_saved") == rfield(r, "gid_fs")
              and rfield(r, "gid_eff") != "0"
              and rfield(r, "gid_eff") != field(r, "issuer_gid"),
              "real=" + rfield(r, "gid_real") + " eff=" + rfield(r, "gid_eff")
              + " saved=" + rfield(r, "gid_saved") + " fs=" + rfield(r, "gid_fs")
              + " issuer=" + field(r, "issuer_gid"))
        check(name + ": no supplementary group other than the effective gid",
              rfield(r, "groups_ok") == "1",
              "groups=" + rfield(r, "groups_raw") + " ok=" + rfield(r, "groups_ok"))
        check(name + ": every capability set is empty",
              rfield(r, "caps_ok") == "1",
              "inh=" + rfield(r, "cap_inh") + " prm=" + rfield(r, "cap_prm")
              + " eff=" + rfield(r, "cap_eff") + " bnd=" + rfield(r, "cap_bnd")
              + " amb=" + rfield(r, "cap_amb"))
        check(name + ": NoNewPrivs is 1",
              rfield(r, "no_new_privs") == "1",
              "NoNewPrivs=" + rfield(r, "no_new_privs"))
        check(name + ": the identity holds",
              rfield(r, "identity_ok") == "1",
              "identity_ok=" + rfield(r, "identity_ok"))

    # ---- the happy path: masks are effective ---------------------------
    r = run("positive", "full")
    identity(r, "positive")
    canary_proof(r, "positive")
    check("positive: the renderer runs under a dynamic identity of its own",
          rfield(r, "uid_eff") != "0"
          and rfield(r, "uid_eff") != field(r, "issuer_uid")
          and field(r, "issuer_uid") != "0"
          and field(r, "issuer_uid") != field(r, "probe_uid"),
          "renderer=" + rfield(r, "uid_eff")
          + " issuer=" + field(r, "issuer_uid") + " probe=" + field(r, "probe_uid"))
    check("positive: both canaries behind the required masks are hidden",
          rfield(r, "canary_ok") == "1"
          and rfield(r, "canary1_readable") == "0"
          and rfield(r, "canary2_readable") == "0",
          "canary_ok=" + rfield(r, "canary_ok")
          + " c1=" + rfield(r, "canary1_readable")
          + " c2=" + rfield(r, "canary2_readable"))
    check("positive: the covering mount is a tmpfs mask",
          rfield(r, "mount_ok") == "1"
          and rfield(r, "canary1_fstype") == "tmpfs"
          and rfield(r, "canary2_fstype") == "tmpfs",
          "mount_ok=" + rfield(r, "mount_ok")
          + " c1=" + rfield(r, "canary1_mp") + "/" + rfield(r, "canary1_fstype")
          + " c2=" + rfield(r, "canary2_mp") + "/" + rfield(r, "canary2_fstype"))
    check("positive: no mount is hidden under the masks",
          rfield(r, "canary1_hidden") == "0" and rfield(r, "canary2_hidden") == "0",
          "c1=" + rfield(r, "canary1_hidden") + " c2=" + rfield(r, "canary2_hidden"))
    mount_mask(r, "positive", 1)
    mount_mask(r, "positive", 2)
    check("positive: no mount is required at the canary path itself",
          rfield(r, "canary1_mp") != rfield(r, "canary1_path"),
          "mp=" + rfield(r, "canary1_mp") + " path=" + rfield(r, "canary1_path"))
    check("positive: the entry check passes",
          rfield(r, "allowed") == "1",
          "allowed=" + rfield(r, "allowed") + " reason=" + rfield(r, "reason"))
    check("positive: the check ran before anything was read from standard input",
          rfield(r, "stdin_pos_start") == "0" and rfield(r, "stdin_pos_check") == "0",
          "start=" + rfield(r, "stdin_pos_start")
          + " check=" + rfield(r, "stdin_pos_check"))
    check("positive: the token was read from standard input",
          rfield(r, "token_read") == "1" and int(rfield(r, "stdin_pos_end")) > 0,
          "token_read=" + rfield(r, "token_read")
          + " end=" + rfield(r, "stdin_pos_end")
          + " len=" + rfield(r, "token_len"))
    check("positive: pass-cli was started",
          field(r, "passcli_marker") == "1" and rfield(r, "passcli") == "1",
          "marker=" + field(r, "passcli_marker") + " report=" + rfield(r, "passcli"))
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
          rfield(r, "canary_ok") == "0" and rfield(r, "canary1_readable") == "1",
          "canary_ok=" + rfield(r, "canary_ok")
          + " c1=" + rfield(r, "canary1_readable"))
    check("masks dropped: no mask mount covers the canary",
          rfield(r, "mount_ok") == "0" and rfield(r, "canary1_fstype") != "tmpfs"
          and rfield(r, "canary1_mount_ok") == "0",
          "mount_ok=" + rfield(r, "mount_ok")
          + " c1=" + rfield(r, "canary1_mp") + "/" + rfield(r, "canary1_fstype"))
    canary_proof(r, "masks dropped")
    record_evidence(r, "masks dropped")

    # ---- no mount sandboxing at all ------------------------------------
    r = run("no-mount-sandboxing", "nomount")
    refused(r, "no mount sandboxing")
    identity(r, "no mount sandboxing")
    check("no mount sandboxing: the unit used a static unprivileged account",
          rfield(r, "uid_eff") == field(r, "identity_uid")
          and rfield(r, "uid_eff") != "0"
          and rfield(r, "uid_eff") != field(r, "issuer_uid")
          and rfield(r, "uid_eff") != field(r, "probe_uid"),
          "uid=" + rfield(r, "uid_eff")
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
          + " renderer=" + field(r, "observed_ns")
          + " host=" + field(r, "host_ns"))
    check("no mount sandboxing: the canary was readable",
          rfield(r, "canary_ok") == "0" and rfield(r, "mount_ok") == "0",
          "canary_ok=" + rfield(r, "canary_ok") + " mount_ok=" + rfield(r, "mount_ok"))
    canary_proof(r, "no mount sandboxing")
    record_evidence(r, "no mount sandboxing")

    # ---- masks dropped and every path mode 0700 ------------------------
    r = run("vacuous-canary", "dac")
    refused(r, "vacuous canary")
    identity(r, "vacuous canary")
    check("vacuous canary: the canary test could not refuse",
          rfield(r, "canary_ok") == "1"
          and rfield(r, "canary1_readable") == "0"
          and rfield(r, "canary2_readable") == "0",
          "canary_ok=" + rfield(r, "canary_ok")
          + " c1=" + rfield(r, "canary1_readable")
          + " c2=" + rfield(r, "canary2_readable"))
    check("vacuous canary: only the mount evidence refused",
          rfield(r, "mount_ok") == "0"
          and rfield(r, "canary1_fstype") != "tmpfs"
          and rfield(r, "canary2_fstype") != "tmpfs"
          and rfield(r, "canary1_mount_ok") == "0"
          and rfield(r, "canary2_mount_ok") == "0",
          "mount_ok=" + rfield(r, "mount_ok")
          + " c1=" + rfield(r, "canary1_mp") + "/" + rfield(r, "canary1_fstype")
          + " c2=" + rfield(r, "canary2_mp") + "/" + rfield(r, "canary2_fstype"))
    check("vacuous canary: the paths were mode 0700 and unreadable to the probe",
          field(r, "session_mode") == "700"
          and field(r, "issuer_canary_root") == "1"
          and field(r, "issuer_canary_probe") == "0"
          and field(r, "base_canary_probe") == "0",
          "session_mode=" + field(r, "session_mode")
          + " root=" + field(r, "issuer_canary_root")
          + " probe=" + field(r, "issuer_canary_probe"))
    check("vacuous canary: the refusal names the mount evidence",
          rfield(r, "reason") == "a required mask is not an inaccessible read-only tmpfs mount",
          "reason=" + rfield(r, "reason"))
    record_evidence(r, "vacuous canary")

    # ---- no unit at all: the correct identity, the host namespace ------
    r = run("no-unit", "setpriv")
    identity(r, "no unit")
    check("no unit: the check ran under the identity the unit would give",
          rfield(r, "uid_eff") == field(r, "unit_uid")
          and rfield(r, "uid_eff") != "0"
          and rfield(r, "uid_eff") != field(r, "issuer_uid"),
          "uid=" + rfield(r, "uid_eff") + " unit_uid=" + field(r, "unit_uid")
          + " issuer=" + field(r, "issuer_uid"))
    check("no unit: the gid it ran under is not the issuer's either",
          rfield(r, "gid_eff") != field(r, "issuer_gid")
          and rfield(r, "gid_eff") != "0",
          "gid=" + rfield(r, "gid_eff") + " issuer_gid=" + field(r, "issuer_gid"))
    check("no unit: it was in the host mount namespace",
          field(r, "ns_is_host") == "1",
          "ns_is_host=" + field(r, "ns_is_host"))
    check("no unit: the entry check refuses",
          rfield(r, "allowed") == "0",
          "allowed=" + rfield(r, "allowed") + " reason=" + rfield(r, "reason"))
    check("no unit: nothing was read from the token's standard input",
          rfield(r, "stdin_pos_start") == "0"
          and rfield(r, "stdin_pos_check") == "0"
          and rfield(r, "stdin_pos_end") == "0",
          "start=" + rfield(r, "stdin_pos_start")
          + " check=" + rfield(r, "stdin_pos_check")
          + " end=" + rfield(r, "stdin_pos_end"))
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
          rfield(r, "mount_ok") == "0" and rfield(r, "canary_ok") == "0",
          "mount_ok=" + rfield(r, "mount_ok") + " canary_ok=" + rfield(r, "canary_ok"))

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
          field(r, "report_file_present") == "0",
          "report_file_present=" + field(r, "report_file_present"))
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
          rfield(r, "allowed") == "1",
          "allowed=" + rfield(r, "allowed") + " reason=" + rfield(r, "reason"))
    check("concurrent: the canary created while it was alive stayed hidden",
          rfield(r, "canary_ok") == "1" and rfield(r, "canary3_readable") == "0",
          "canary_ok=" + rfield(r, "canary_ok")
          + " c3=" + rfield(r, "canary3_path")
          + " readable=" + rfield(r, "canary3_readable"))
    check("concurrent: that canary exists and is readable without masking",
          field(r, "late_canary_present") == "1"
          and field(r, "late_canary_root") == "1"
          and field(r, "late_canary_probe") == "1",
          "present=" + field(r, "late_canary_present")
          + " root=" + field(r, "late_canary_root")
          + " probe=" + field(r, "late_canary_probe"))
    check("concurrent: the token was read, pass-cli ran and one frame was emitted",
          rfield(r, "token_read") == "1"
          and field(r, "passcli_marker") == "1"
          and field(r, "frames_lines") == "1"
          and field(r, "published") == "YES",
          "token=" + rfield(r, "token_read")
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
          rfield(r, "allowed") == "1",
          "allowed=" + rfield(r, "allowed") + " reason=" + rfield(r, "reason"))
    check("nested: the path created while it was alive stayed hidden",
          rfield(r, "canary_ok") == "1" and rfield(r, "canary3_readable") == "0",
          "canary_ok=" + rfield(r, "canary_ok")
          + " c3=" + rfield(r, "canary3_path")
          + " readable=" + rfield(r, "canary3_readable"))
    check("nested: it is covered by the ancestor mask and not by a mount of its own",
          rfield(r, "canary3_mp") == field(r, "base")
          and rfield(r, "canary3_mp") != rfield(r, "canary3_path")
          and rfield(r, "canary3_fstype") == "tmpfs",
          "mp=" + rfield(r, "canary3_mp")
          + " path=" + rfield(r, "canary3_path")
          + " fstype=" + rfield(r, "canary3_fstype"))
    mount_mask(r, "nested", 3)
    check("nested: that path exists and is readable without masking",
          field(r, "nested_canary_present") == "1"
          and field(r, "nested_canary_root") == "1"
          and field(r, "nested_canary_probe") == "1",
          "present=" + field(r, "nested_canary_present")
          + " root=" + field(r, "nested_canary_root")
          + " probe=" + field(r, "nested_canary_probe"))
    check("nested: the token was read, pass-cli ran and one frame was emitted",
          rfield(r, "token_read") == "1"
          and field(r, "passcli_marker") == "1"
          and field(r, "frames_lines") == "1"
          and field(r, "published") == "YES",
          "token=" + rfield(r, "token_read")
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
          rfield(r, "canary_ok") == "0" and rfield(r, "canary1_readable") == "1",
          "canary_ok=" + rfield(r, "canary_ok")
          + " c1=" + rfield(r, "canary1_readable"))
    check("mask defeated: the mount evidence refuses as well",
          rfield(r, "mount_ok") == "0" and rfield(r, "canary1_fstype") != "tmpfs",
          "mount_ok=" + rfield(r, "mount_ok")
          + " c1=" + rfield(r, "canary1_mp") + "/" + rfield(r, "canary1_fstype"))
    check("mask defeated: the recreated path is readable without masking",
          field(r, "recreated_canary_present") == "1"
          and field(r, "recreated_canary_root") == "1"
          and field(r, "recreated_canary_probe") == "1",
          "present=" + field(r, "recreated_canary_present")
          + " root=" + field(r, "recreated_canary_root")
          + " probe=" + field(r, "recreated_canary_probe"))
    check("mask defeated: the other mask still held",
          rfield(r, "canary2_readable") == "0"
          and rfield(r, "canary2_fstype") == "tmpfs",
          "c2=" + rfield(r, "canary2_readable")
          + " fstype=" + rfield(r, "canary2_fstype"))
    mount_mask(r, "mask defeated", 2)
    record_evidence(r, "mask defeated")

    # ---- a mask under an ancestor the renderer cannot traverse ---------
    r = run("private-ancestor", "private-ancestor")
    identity(r, "private ancestor")
    check("private ancestor: the issuer home is mode 0700 and belongs to the issuer",
          field(r, "issuer_home_mode") == "700"
          and field(r, "issuer_home_owner")
          == field(r, "issuer_uid") + ":" + field(r, "issuer_gid"),
          "mode=" + field(r, "issuer_home_mode")
          + " owner=" + field(r, "issuer_home_owner")
          + " issuer=" + field(r, "issuer_uid") + ":" + field(r, "issuer_gid"))
    check("private ancestor: root reads the canary and an ordinary user cannot",
          field(r, "issuer_canary_root") == "1"
          and field(r, "issuer_canary_probe") == "0",
          "root=" + field(r, "issuer_canary_root")
          + " probe=" + field(r, "issuer_canary_probe"))
    check("private ancestor: the mount point of the mask could not be stat'ed",
          rfield(r, "canary1_mode_denied") == "1"
          and rfield(r, "canary1_mp_mode") == "unknown",
          "denied=" + rfield(r, "canary1_mode_denied")
          + " mode=" + rfield(r, "canary1_mp_mode"))
    check("private ancestor: the mask is proved from the mount table alone",
          rfield(r, "canary1_mount_ok") == "1"
          and rfield(r, "canary1_mode_ok") == "1"
          and rfield(r, "canary1_fstype") == "tmpfs"
          and rfield(r, "canary1_opts_ro") == "1"
          and rfield(r, "canary1_mp") == field(r, "session")
          and "/inaccessible/" in rfield(r, "canary1_rootfield"),
          "mp=" + rfield(r, "canary1_mp")
          + " fstype=" + rfield(r, "canary1_fstype")
          + " opts=" + rfield(r, "canary1_opts")
          + " sbopts=" + rfield(r, "canary1_sbopts")
          + " rootfield=" + rfield(r, "canary1_rootfield")
          + " mode_ok=" + rfield(r, "canary1_mode_ok"))
    check("private ancestor: the canary behind the mask is hidden",
          rfield(r, "canary_ok") == "1" and rfield(r, "canary1_readable") == "0",
          "canary_ok=" + rfield(r, "canary_ok")
          + " c1=" + rfield(r, "canary1_readable"))
    check("private ancestor: the entry check passes",
          rfield(r, "allowed") == "1",
          "allowed=" + rfield(r, "allowed") + " reason=" + rfield(r, "reason"))
    check("private ancestor: the token was read, pass-cli ran and one frame was emitted",
          rfield(r, "token_read") == "1"
          and field(r, "passcli_marker") == "1"
          and field(r, "frames_lines") == "1"
          and field(r, "published") == "YES",
          "token=" + rfield(r, "token_read")
          + " passcli=" + field(r, "passcli_marker")
          + " frames=" + field(r, "frames_lines")
          + " published=" + field(r, "published"))
    passcli_evidence(r, "private ancestor")
    record_evidence(r, "private ancestor")
    one_unit_no_retry(r, "private ancestor")

    # ---- the same world with the mask under the ancestor dropped -------
    r = run("unmasked-ancestor", "private-ancestor-unmasked")
    refused(r, "unmasked ancestor")
    identity(r, "unmasked ancestor")
    check("unmasked ancestor: the canary test could not refuse",
          rfield(r, "canary_ok") == "1" and rfield(r, "canary1_readable") == "0",
          "canary_ok=" + rfield(r, "canary_ok")
          + " c1=" + rfield(r, "canary1_readable"))
    check("unmasked ancestor: the mount evidence is what refused",
          rfield(r, "mount_ok") == "0"
          and rfield(r, "canary1_fstype") != "tmpfs"
          and rfield(r, "canary1_mount_ok") == "0"
          and rfield(r, "reason")
          == "a required mask is not an inaccessible read-only tmpfs mount",
          "mount_ok=" + rfield(r, "mount_ok")
          + " c1=" + rfield(r, "canary1_mp") + "/" + rfield(r, "canary1_fstype")
          + " reason=" + rfield(r, "reason"))
    check("unmasked ancestor: the other mask still held",
          rfield(r, "canary2_readable") == "0"
          and rfield(r, "canary2_fstype") == "tmpfs",
          "c2=" + rfield(r, "canary2_readable")
          + " fstype=" + rfield(r, "canary2_fstype"))
    mount_mask(r, "unmasked ancestor", 2)
    record_evidence(r, "unmasked ancestor")

    # ---- a real submount buried under a masked ancestor ----------------
    r = run("submount-buried", "submount")
    check("submount: the supervisor waited for another mount namespace",
          field(r, "ns_wait") == "ok",
          "ns_wait=" + field(r, "ns_wait")
          + " unit_ns=" + field(r, "unit_ns_observed"))
    check("submount: the mount reached the namespace of the unit",
          field(r, "submount_created") == "1" and field(r, "submount_in_unit") == "1",
          "created=" + field(r, "submount_created")
          + " in_unit=" + field(r, "submount_in_unit"))
    check("submount: the entry check passes",
          rfield(r, "allowed") == "1",
          "allowed=" + rfield(r, "allowed") + " reason=" + rfield(r, "reason"))
    check("submount: the canary is covered by the mask of the ancestor",
          rfield(r, "canary3_mp") == field(r, "base")
          and rfield(r, "canary3_fstype") == "tmpfs"
          and rfield(r, "canary3_readable") == "0",
          "mp=" + rfield(r, "canary3_mp")
          + " fstype=" + rfield(r, "canary3_fstype")
          + " readable=" + rfield(r, "canary3_readable"))
    check("submount: the longer mount point was hidden and not used",
          rfield(r, "canary3_hidden") == "1"
          and rfield(r, "canary3_hidden_mp") == field(r, "sub_dst"),
          "hidden=" + rfield(r, "canary3_hidden")
          + " hidden_mp=" + rfield(r, "canary3_hidden_mp")
          + " sub_dst=" + field(r, "sub_dst"))
    mount_mask(r, "submount", 3)
    check("submount: the canary under the submount is readable without masking",
          field(r, "sub_canary_present") == "1"
          and field(r, "sub_canary_root") == "1"
          and field(r, "sub_canary_probe") == "1",
          "present=" + field(r, "sub_canary_present")
          + " root=" + field(r, "sub_canary_root")
          + " probe=" + field(r, "sub_canary_probe"))
    check("submount: the token was read, pass-cli ran and one frame was emitted",
          rfield(r, "token_read") == "1"
          and field(r, "passcli_marker") == "1"
          and field(r, "frames_lines") == "1"
          and field(r, "published") == "YES",
          "token=" + rfield(r, "token_read")
          + " passcli=" + field(r, "passcli_marker")
          + " frames=" + field(r, "frames_lines")
          + " published=" + field(r, "published"))
    passcli_evidence(r, "submount")
    record_evidence(r, "submount")
    one_unit_no_retry(r, "submount")

    # ---- the same world with every mask dropped ------------------------
    r = run("unmasked-submount", "submount-nomasks")
    refused(r, "unmasked submount")
    check("unmasked submount: the canary under the submount is readable",
          rfield(r, "canary_ok") == "0" and rfield(r, "canary3_readable") == "1",
          "canary_ok=" + rfield(r, "canary_ok")
          + " c3=" + rfield(r, "canary3_readable"))
    check("unmasked submount: the visible mount is the submount itself",
          rfield(r, "canary3_mp") == field(r, "sub_dst")
          and rfield(r, "canary3_fstype") != "tmpfs"
          and rfield(r, "canary3_mount_ok") == "0",
          "mp=" + rfield(r, "canary3_mp")
          + " fstype=" + rfield(r, "canary3_fstype")
          + " mount_ok=" + rfield(r, "canary3_mount_ok"))
    record_evidence(r, "unmasked submount")

    # ---- a masked path that contains a space ---------------------------
    r = run("space-path", "space")
    check("space: the masked path contains a space",
          " " in field(r, "base"),
          "base=" + field(r, "base"))
    check("space: the entry check passes",
          rfield(r, "allowed") == "1",
          "allowed=" + rfield(r, "allowed") + " reason=" + rfield(r, "reason"))
    check("space: the canary is covered by the mask at the path with the space",
          rfield(r, "canary2_mp") == field(r, "base")
          and rfield(r, "canary2_fstype") == "tmpfs"
          and rfield(r, "canary2_readable") == "0",
          "mp=" + rfield(r, "canary2_mp")
          + " fstype=" + rfield(r, "canary2_fstype")
          + " readable=" + rfield(r, "canary2_readable"))
    mount_mask(r, "space", 2)
    check("space: the token was read, pass-cli ran and one frame was emitted",
          rfield(r, "token_read") == "1"
          and field(r, "passcli_marker") == "1"
          and field(r, "frames_lines") == "1"
          and field(r, "published") == "YES",
          "token=" + rfield(r, "token_read")
          + " passcli=" + field(r, "passcli_marker")
          + " frames=" + field(r, "frames_lines")
          + " published=" + field(r, "published"))
    passcli_evidence(r, "space")
    record_evidence(r, "space")
    one_unit_no_retry(r, "space")

    # ---- the same world with every mask dropped ------------------------
    r = run("unmasked-space", "space-nomasks")
    refused(r, "unmasked space")
    check("unmasked space: the canary is readable and no mask covers it",
          rfield(r, "canary_ok") == "0"
          and rfield(r, "canary2_readable") == "1"
          and rfield(r, "canary2_fstype") != "tmpfs"
          and rfield(r, "mount_ok") == "0",
          "canary_ok=" + rfield(r, "canary_ok")
          + " c2=" + rfield(r, "canary2_readable")
          + " mp=" + rfield(r, "canary2_mp")
          + " fstype=" + rfield(r, "canary2_fstype"))
    record_evidence(r, "unmasked space")

    print("### SUMMARY ###")
    print("failed: " + str(len(failures)))
    assert not failures, "failed checks: " + str(failures)
  '';
}
