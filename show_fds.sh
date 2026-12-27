#!/bin/bash
# show_fds.sh - расшифровка открытых дескрипторов процессов.
# Запуск:  sudo ./show_fds.sh <pid> [pid ...]
# Пример:  sudo ./show_fds.sh $(pgrep -f '^./prog_06_0')     # оба процесса чата сразу

[[ $# -ge 1 ]] || { echo "Использование: sudo $0 <pid> [pid ...]"; exit 1; }
declare -A ends                              # объект -> список "pid:fd:режим"

for pid in "$@"; do
    [[ -d /proc/$pid ]] || { echo "Нет процесса $pid"; continue; }
    echo
    echo "=== pid $pid: $(tr '\0' ' ' < /proc/$pid/cmdline | cut -c1-70)"
    printf '%-4s %-8s %-34s %s\n' "fd" "режим" "объект" "что это"

    for f in $(ls /proc/$pid/fd | sort -n); do
        target=$(readlink "/proc/$pid/fd/$f")
        flags=$(awk '/^flags:/{print $2}' "/proc/$pid/fdinfo/$f")     # восьмеричное число
        case $(( 8#$flags & 3 )) in 0) mode="чтение";; 1) mode="запись";; *) mode="чт+зап";; esac

        case $target in
            pipe:*)       kind="неименованный pipe, номер канала ${target//[^0-9]/}";;
            socket:*)     kind="сокет";;
            /dev/pts/*|/dev/tty*) kind="терминал";;
            /dev/null)    kind="/dev/null";;
            anon_inode:*) kind="служебный объект ядра";;
            /*)           [[ -p $target ]] && kind="ИМЕНОВАННЫЙ FIFO (файл)" || kind="файл";;
            *)            kind="";;
        esac
        printf '%-4s %-8s %-34s %s\n' "$f" "$mode" "$target" "$kind"

        # запоминаем концы каналов, чтобы потом показать, кто с кем связан
        [[ $target == pipe:* || $kind == "ИМЕНОВАННЫЙ FIFO (файл)" ]] && ends[$target]+="$pid:$f:$mode "
    done
done

echo
echo "=== Кто с кем связан (один и тот же канал в разных процессах)"
for obj in "${!ends[@]}"; do
    read -ra list <<< "${ends[$obj]}"
    pids=$(printf '%s\n' "${list[@]}" | cut -d: -f1 | sort -u | wc -l)
    if (( pids == 1 )); then
        echo "$obj: оба конца в одном процессе (служебный канал самого процесса)"
    else
        line=""
        for e in "${list[@]}"; do IFS=: read -r p f m <<< "$e"; line+="pid $p fd$f ($m);  "; done
        echo "$obj: $line"
    fi
done | sort
