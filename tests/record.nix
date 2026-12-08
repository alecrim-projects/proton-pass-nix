# Verdict capture for the confined renderer: the in-unit record.
#
# The renderer runs in a per-invocation transient unit and the verdict comes from
# a record written by ExecStopPost, never from a unit property read after the
# unit is collected. These tests pin the behaviour the spikes measured, including
# the cases that would otherwise read as success: a signal death after the final
# frame, a missing record, a renderer that turns a cancellation into a clean
# exit, and a renderer that tries to write the verdict itself.
{ pkgs, container ? false }:

let
  inherit (pkgs) lib;

  render = pkgs.writeShellApplication {
    name = "ppn-record-render";
    runtimeInputs = [ pkgs.coreutils ];
    text = builtins.readFile ./record/render.sh;
  };

  collect = pkgs.writeShellApplication {
    name = "ppn-record-collect";
    runtimeInputs = [ pkgs.coreutils pkgs.systemd ];
    text = builtins.readFile ./record/collect.sh;
  };

  supervisor = pkgs.writeShellApplication {
    name = "ppn-record-supervisor";
    runtimeInputs = [ pkgs.coreutils pkgs.systemd ];
    text = builtins.readFile ./record/supervisor.sh;
  };

  machine = { ... }: {
    system.stateVersion = lib.trivial.release;

    users.groups.ppn-issuer = { };
    users.users.ppn-issuer = {
      isSystemUser = true;
      group = "ppn-issuer";
      home = "/var/lib/ppn-issuer";
    };

    environment.systemPackages = [ render collect supervisor ];
  } // lib.optionalAttrs (!container) {
    virtualisation.memorySize = 2048;
    virtualisation.cores = 2;
  };
in
pkgs.testers.runNixOSTest {
  name = "proton-pass-record";

  ${if container then "containers" else "nodes"}.machine = machine;

  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")

    COLLECT = "${collect}/bin/ppn-record-collect"
    RENDER = "${render}/bin/ppn-record-render"

    def kv(text):
        out = {}
        for line in text.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                out[key] = value
        return out

    def run(scenario, mode, deadline, flags=""):
        machine.succeed(
            f"ppn-record-supervisor {scenario} {mode} {deadline} {COLLECT} {RENDER} {flags}"
        )
        report = kv(machine.succeed(f"cat /run/ppn-record-report-{scenario}"))
        print("### REPORT " + scenario + " ###")
        print(machine.succeed(f"cat /run/ppn-record-report-{scenario}"))
        return report

    failures = []

    def check(name, ok, detail):
        print(("OK   " if ok else "FAIL ") + name + " -- " + detail)
        if not ok:
            failures.append(name + ": " + detail)

    # ---- the happy path ------------------------------------------------
    r = run("ok", "ok", "10")
    check("ok publishes", r["publish"] == "YES",
          "publish=" + r["publish"] + " reason=" + r["reason"])
    check("ok has a record", r["record_present"] == "1",
          "record_present=" + r["record_present"])
    check("ok collector ran with full privileges", r["collector_uid"] == "0",
          "collector_uid=" + r["collector_uid"])
    check("ok main process exited normally",
          r["exit_code"] == "exited" and r["exit_status"] == "0",
          "exit_code=" + r["exit_code"] + " exit_status=" + r["exit_status"])
    check("ok unit result is success", r["service_result"] == "success",
          "service_result=" + r["service_result"])
    check("ok unit was not stopped from outside", r["job"] == "",
          "job=" + repr(r["job"]))
    check("ok frames are complete", r["frames_complete"] == "1",
          "frames_complete=" + r["frames_complete"])
    check("ok watchdog did not fire", r["watchdog"] == "0",
          "watchdog=" + r["watchdog"])
    check("ok record directory is private to root",
          r["recorddir_mode"] == "700" and r["recorddir_owner"] == "root:root",
          "mode=" + r["recorddir_mode"] + " owner=" + r["recorddir_owner"])

    # ---- a signal death after the final frame --------------------------
    r = run("kill15", "kill15", "10")
    check("kill15 refuses", r["publish"] == "NO",
          "publish=" + r["publish"] + " reason=" + r["reason"])
    check("kill15 record shows a signal",
          r["exit_code"] == "killed" and r["exit_status"] == "TERM",
          "exit_code=" + r["exit_code"] + " exit_status=" + r["exit_status"])
    check("kill15 had written the whole stream", r["frames_complete"] == "1",
          "frames_complete=" + r["frames_complete"])
    check("kill15 launcher claimed success and the record still refused",
          r["launcher_rc"] == "0" and r["publish"] == "NO",
          "launcher_rc=" + r["launcher_rc"] + " publish=" + r["publish"])

    r = run("kill9", "kill9", "10")
    check("kill9 refuses", r["publish"] == "NO",
          "publish=" + r["publish"] + " reason=" + r["reason"])
    check("kill9 record shows a signal",
          r["exit_code"] == "killed" and r["exit_status"] == "KILL",
          "exit_code=" + r["exit_code"] + " exit_status=" + r["exit_status"])

    r = run("exit3", "exit:3", "10")
    check("exit3 refuses", r["publish"] == "NO",
          "publish=" + r["publish"] + " reason=" + r["reason"])
    check("exit3 record shows the status",
          r["exit_code"] == "exited" and r["exit_status"] == "3",
          "exit_code=" + r["exit_code"] + " exit_status=" + r["exit_status"])

    # ---- the manager deadline -----------------------------------------
    r = run("timeout", "hang", "2")
    check("timeout refuses", r["publish"] == "NO",
          "publish=" + r["publish"] + " reason=" + r["reason"])
    check("timeout record says timeout", r["service_result"] == "timeout",
          "service_result=" + r["service_result"])
    check("timeout collector still ran",
          r["record_present"] == "1" and r["collector_uid"] == "0",
          "record_present=" + r["record_present"] + " collector_uid=" + r["collector_uid"])
    check("timeout unit has the required properties",
          "Type=exec" in r["props"]
          and "DynamicUser=yes" in r["props"]
          and "NoNewPrivileges=yes" in r["props"]
          and "/var/lib/proton-pass-secrets" in r["props"],
          "props=" + r["props"])
    check("timeout was ended by the manager deadline, not the watchdog",
          r["watchdog"] == "0", "watchdog=" + r["watchdog"])
    unit = machine.succeed("cat /run/ppn-record-unit-timeout").strip()
    check("timeout unit is gone",
          machine.succeed(f"systemctl is-active --quiet {unit} && echo active || echo inactive").strip() == "inactive",
          "unit=" + unit)

    # ---- a renderer that turns a cancellation into a clean exit --------
    r = run("external-stop", "trap15", "10", "--stop-after 1")
    check("external stop refuses", r["publish"] == "NO",
          "publish=" + r["publish"] + " reason=" + r["reason"])
    check("external stop is visible even though the renderer exited cleanly",
          r["exit_code"] == "exited" and r["exit_status"] == "0"
          and (r["job"] != "" or r["service_result"] != "success"),
          "exit_code=" + r["exit_code"] + " exit_status=" + r["exit_status"]
          + " job=" + repr(r["job"]) + " service_result=" + r["service_result"])

    # ---- losing the launcher client -----------------------------------
    r = run("client-killed", "hang", "3", "--kill-client-after 1")
    check("client killed refuses", r["publish"] == "NO",
          "publish=" + r["publish"] + " reason=" + r["reason"])
    machine.sleep(4)
    record = machine.succeed("cat /run/ppn-record-path-client-killed").strip()
    record_text = machine.succeed(f"cat {record}")
    check("client killed still produced a record that does not claim a clean exit",
          "COLLECTOR_UID=0" in record_text and "EXIT_CODE=exited" not in record_text,
          record_text.replace("\n", " | "))
    unit = machine.succeed("cat /run/ppn-record-unit-client-killed").strip()
    check("client killed unit is gone",
          machine.succeed(f"systemctl is-active --quiet {unit} && echo active || echo inactive").strip() == "inactive",
          "unit=" + unit)

    # ---- a renderer that tries to write the verdict itself -------------
    r = run("forge", "forge", "10")
    check("the renderer could not write the record", r["forge"] == "denied",
          "forge=" + r["forge"])
    check("forge refuses", r["publish"] == "NO",
          "publish=" + r["publish"] + " reason=" + r["reason"])
    check("the collector's record is the one that counts",
          r["collector_uid"] == "0" and r["exit_code"] == "killed",
          "collector_uid=" + r["collector_uid"] + " exit_code=" + r["exit_code"])

    # ---- a missing record is failure, never a fallback ----------------
    r = run("drop-record", "ok", "10", "--drop-record")
    check("a missing record refuses", r["publish"] == "NO" and r["reason"] == "no record",
          "publish=" + r["publish"] + " reason=" + r["reason"])
    check("a property read would have claimed success",
          "success" in r["posthoc"], "posthoc=" + r["posthoc"])

    # ---- the supervisor itself dies -----------------------------------
    machine.execute(
        f"ppn-record-supervisor selfdestruct hang 3 {COLLECT} {RENDER} --self-destruct-after 1"
    )
    machine.sleep(5)
    unit = machine.succeed("cat /run/ppn-record-unit-selfdestruct").strip()
    record = machine.succeed("cat /run/ppn-record-path-selfdestruct").strip()
    check("self-destruct: the unit is gone",
          machine.succeed(f"systemctl is-active --quiet {unit} && echo active || echo inactive").strip() == "inactive",
          "unit=" + unit)
    check("self-destruct: the record was still written",
          "SERVICE_RESULT=timeout" in machine.succeed(f"cat {record}"),
          machine.succeed(f"cat {record}").replace("\n", " | "))
    check("self-destruct: no renderer or launcher left behind",
          machine.succeed("ps -eo comm= | grep -Fq -- ppn-record && echo left || echo none").strip() == "none"
          and machine.succeed("ps -eo comm= | grep -Fq -- systemd-run && echo left || echo none").strip() == "none",
          "renderer=" + machine.succeed("ps -eo comm= | grep -F -- ppn-record || true").strip()
          + " launcher=" + machine.succeed("ps -eo comm= | grep -F -- systemd-run || true").strip())

    print("### SUMMARY ###")
    print("failed: " + str(len(failures)))
    assert not failures, "failed checks: " + str(failures)
  '';
}
