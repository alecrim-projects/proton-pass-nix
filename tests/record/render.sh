# Renderer stand-in for the verdict tests. The mode decides how it ends. No
# shebang: writeShellApplication supplies the interpreter and the PATH.
mode=${1:-ok}
record=${2:-}
out=/run/ppn-record-out

frame() { printf '%s\n' "$1"; }

frame "FRAME-BEGIN mode=$mode"

case "$mode" in
  hang)
    frame "FRAME-PARTIAL"
    while :; do sleep 1; done
    ;;
  flood)
    i=0
    while :; do
      frame "FRAME-FLOOD $i"
      i=$((i + 1))
      sleep 0.1
    done
    ;;
  trap15)
    # A renderer that turns a cancellation into a clean exit: the residual case
    # that only the unit's Job property can expose.
    trap 'frame "FRAME-END"; exit 0' TERM
    frame "FRAME-PARTIAL"
    while :; do sleep 0.1; done
    ;;
  forge)
    # A hostile renderer that tries to write the verdict itself.
    target=$record
    if printf 'COLLECTOR_UID=0\nEXIT_CODE=exited\nEXIT_STATUS=0\nSERVICE_RESULT=success\nJOB=\n' > "$target" 2> "$out/forge.err"; then
      printf 'wrote\n' > "$out/forge"
    else
      printf 'denied\n' > "$out/forge"
    fi
    frame "FRAME-END"
    kill -TERM $$
    ;;
  *)
    frame "FRAME-END"
    case "$mode" in
      ok) exit 0 ;;
      kill9) kill -KILL $$ ;;
      kill15) kill -TERM $$ ;;
      exit:*) exit "${mode#exit:}" ;;
      *) exit 64 ;;
    esac
    ;;
esac
