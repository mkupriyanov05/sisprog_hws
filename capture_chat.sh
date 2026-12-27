#!/bin/bash
# capture_chat.sh - интерактивный запуск tshark для проверки шифрования чата.
# Запуск: ./capture_chat.sh      (остановка захвата: Ctrl+C)
# Для захвата нужны права root - скрипт сам добавит sudo.
# Если захват сохраняется в .pcap, в конце печатается команда scp для Windows.

# --- настройки (при необходимости поправьте) ---------------------------------
VM_USER=${VM_USER:-mkupriyanov05}
VM_HOST=${VM_HOST:-192.168.150.129}
PCAP_DIR=${PCAP_DIR:-/home/mkupriyanov05/sisprog_hws/pcap_files}      # куда сохранять на ВМ
WIN_DIR=${WIN_DIR:-'C:\Users\Mike Kupriyanov\Desktop\5_kurs\masters1\Uze\pcap_files'}

command -v tshark >/dev/null || { echo "tshark не найден: sudo apt install tshark"; exit 1; }

# --- вопросы ---------------------------------------------------------------
read -r -p "Протокол (tcp/udp/icmp) [udp]: " proto
proto=${proto:-udp}; proto=${proto,,}
case $proto in tcp|udp|icmp) ;; *) echo "Неизвестный протокол: $proto"; exit 1 ;; esac

read -r -p "Интерфейс (список: tshark -D; lo = обмен на этой же машине) [lo]: " iface
iface=${iface:-lo}

read -r -p "Адрес пира (Enter - любой): " host

filter=$proto
[[ -n $host ]] && filter+=" and host $host"

if [[ $proto != icmp ]]; then           # у ICMP портов нет
    read -r -p "Порт(ы) через пробел, Enter - любой (UDP-чат: оба, напр. 5001 5002): " ports
    if [[ -n $ports ]]; then
        list=""
        for p in $ports; do
            [[ $p =~ ^[0-9]+$ ]] || { echo "Порт должен быть числом: $p"; exit 1; }
            list+="${list:+ or }port $p"
        done
        filter+=" and ($list)"
    fi
fi

args=(-i "$iface" -f "$filter")

read -r -p "Показывать байты пакетов (hex)? [Y/n]: " a
[[ ${a,,} != n ]] && args+=(-x)

read -r -p "Имя .pcap-файла для Wireshark (Enter - не сохранять): " name
if [[ -n $name ]]; then
    name=$(basename "$name")
    [[ $name == *.pcap ]] || name+=".pcap"
    owner=${SUDO_USER:-$(id -un)}       # настоящий пользователь, даже если скрипт запущен через sudo
    if [[ ! -d $PCAP_DIR ]]; then
        mkdir -p "$PCAP_DIR" && chown "$owner:" "$PCAP_DIR" || exit 1
    fi
    file=$PCAP_DIR/$name
    # Пишем сначала в /tmp: захват делает дочерний процесс dumpcap, и под root его часто
    # не пускают писать в чужую домашнюю папку (AppArmor / сброс прав) -> "Permission denied".
    # Готовый файл скрипт скопирует в $PCAP_DIR сам, уже после захвата.
    tmp=/tmp/capture_chat_$$.pcap
    args+=(-w "$tmp" -P)                # -P: и писать в файл, и показывать на экране
else
    read -r -p "Показывать только пакеты чата (с меткой P2PC)? [y/N]: " a
    [[ ${a,,} == y ]] && args+=(-Y 'frame contains "P2PC"')
fi

# --- запуск ----------------------------------------------------------------
SUDO=""; [[ $EUID -ne 0 ]] && SUDO=sudo
cmd=($SUDO tshark "${args[@]}")

echo
printf 'Запускаю: '
for a in "${cmd[@]}"; do                # аргументы с пробелами показываем в кавычках
    [[ $a == *[\ \(\"]* ]] && printf "'%s' " "$a" || printf '%s ' "$a"
done
echo
echo "(остановка - Ctrl+C)"; echo

# Ctrl+C должен остановить tshark, но не сам скрипт: иначе не напечатаем подсказку.
# (trap с обработчиком, а не с пустой строкой: дочерний процесс сбросит его в стандартное поведение.)
trap : INT
"${cmd[@]}"
trap - INT

# --- после захвата: файл и команда scp ---------------------------------------
if [[ -n $name ]]; then
    echo
    if $SUDO test -f "$tmp"; then
        # копируем от имени root (временный файл может принадлежать root или другому пользователю),
        # затем отдаём файл вам - иначе scp под обычным пользователем его не прочитает
        if $SUDO cp "$tmp" "$file" && $SUDO chown "$owner:" "$file"; then
            $SUDO rm -f "$tmp"
            echo "Захват сохранён на ВМ: $file ($(du -h "$file" | cut -f1))"
            echo
            echo "Скопируйте его на Windows - выполните В POWERSHELL/CMD НА WINDOWS (не на ВМ):"
            echo
            echo "scp $VM_USER@$VM_HOST:$file \"$WIN_DIR\""
            echo
            echo "Затем откройте файл в Wireshark; фильтр, чтобы оставить только пакеты чата:  frame contains \"P2PC\""
        else
            echo "Не удалось скопировать $tmp в $PCAP_DIR - файл остался во временной папке."
        fi
    else
        echo "Файл захвата не создан - причину см. в сообщении tshark выше."
    fi
fi
