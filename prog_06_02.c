/* prog_06_02.c - зашифрованный p2p-чат, связь внутри программы: ИМЕНОВАННЫЙ pipe (FIFO).
 *
 * ЗАДАЧА
 *   Передавать сообщения из одной консоли в другую по зашифрованному каналу
 *   (чат), связь p2p, на выбор сокет TCP / UDP / ICMP. Шифрование должно быть
 *   видно в wireshark/tshark. Дополнительно программа перехватывает все сигналы.
 *
 * УСТРОЙСТВО ПРОГРАММЫ: ДВА ПРОЦЕССА, СВЯЗАННЫЕ FIFO
 *
 *   консоль --> [ИНТЕРФЕЙС] --ui2net--> [СЕТЬ: шифрование + сокет] ==сеть==> пир
 *   консоль <-- [ИНТЕРФЕЙС] <--net2ui-- [СЕТЬ: расшифровка + сокет] <==сеть== пир
 *
 *   ИНТЕРФЕЙС (родитель) - единственный, кто работает с клавиатурой и экраном.
 *     Введённую строку пишет в FIFO ui2net, а всё, что пришло из net2ui, печатает.
 *   СЕТЬ (потомок, создан через fork) - единственный, кто работает с сокетом и
 *     шифрованием: строку из ui2net шифрует AES-256-GCM и шлёт пиру; кадр из
 *     сети расшифровывает и отправляет готовый текст "пир> ..." в net2ui.
 *     Статусы и ошибки сетевой процесс тоже присылает через net2ui.
 *
 * ИМЕНОВАННЫЙ pipe (FIFO)
 *   В отличие от pipe() у FIFO есть ИМЯ в файловой системе (ls -l покажет тип
 *   'p'), поэтому его может открыть любой процесс по пути, родство не нужно.
 *   Здесь оба FIFO создаёт интерфейсный процесс функцией mkfifo() в личном
 *   каталоге mkdtemp("/tmp/p2pchat.XXXXXX") с правами 0700/0600 - по ним ходят
 *   сообщения в открытом виде, их не должны читать другие пользователи.
 *   Каждый процесс открывает FIFO сам вызовом open():
 *     - open() БЛОКИРУЕТСЯ, пока вторая сторона не откроет тот же FIFO
 *       (встреча "rendezvous"), поэтому оба процесса открывают FIFO в одинаковом
 *       порядке (сначала ui2net, потом net2ui) - иначе получится взаимная
 *       блокировка;
 *     - сигнал прерывает ожидание (open вернёт EINTR) - см. open_fifo();
 *     - читатель получает EOF, когда писатель закрыл FIFO; писатель при
 *       закрытом читателе получает EPIPE;
 *     - при завершении интерфейс удаляет файлы FIFO (unlink) и каталог (rmdir).
 *   Как и pipe, FIFO - поток байтов без границ сообщений: строки отделяются
 *   '\n', читающий накапливает данные и выделяет строки (take_lines).
 *
 * СЕТЬ И ШИФРОВАНИЕ
 *   TCP  - socket(SOCK_STREAM); один пир ждёт (bind, listen, accept), другой
 *          подключается (connect). Перед кадром 2 байта длины (поток без границ).
 *   UDP  - socket(SOCK_DGRAM); каждый делает bind на свой порт и sendto на порт пира.
 *   ICMP - socket(SOCK_RAW, IPPROTO_ICMP), нужен root; сообщение лежит в поле
 *          данных ICMP Echo Request (как у ping), заголовок и контрольную
 *          сумму программа строит вручную.
 *   Ключ получается из общего пароля (PBKDF2-HMAC-SHA256). Каждое сообщение
 *   шифруется AES-256-GCM со случайным nonce; тег GCM отвергает неверный ключ
 *   и подмену данных. Кадр: "P2PC" | nonce(12) | tag(16) | шифртекст.
 *   Флаг -n отключает шифрование - для сравнения в wireshark.
 *
 * ЗАВЕРШЕНИЕ
 *   /quit или Ctrl+D (или сигнал) в интерфейсе: интерфейс закрывает ui2net,
 *   сетевой процесс видит EOF, закрывает сокет и выходит; интерфейс удаляет FIFO.
 *   Если сеть завершилась первой (пир отключился, ошибка), интерфейс видит EOF
 *   на net2ui и тоже выходит.
 *
 * СИГНАЛЫ (вспомогательная функция)
 *   Оба процесса перехватывают все сигналы (кроме SIGKILL/SIGSTOP) и печатают
 *   их. SIGINT/SIGTERM/SIGHUP/SIGQUIT - корректный выход, остальные только
 *   выводятся. Ctrl+C терминал шлёт обоим процессам - будет два сообщения.
 *
 * ЗАПУСК (две консоли; ключ -k одинаковый)
 *   ./prog_06_02 -m tcp -L 5555 -k пароль        ./prog_06_02 -m tcp -H 127.0.0.1 -P 5555 -k пароль
 *   ./prog_06_02 -m udp -L 5001 -H 127.0.0.1 -P 5002 -k пароль
 *   ./prog_06_02 -m udp -L 5002 -H 127.0.0.1 -P 5001 -k пароль
 *   sudo ./prog_06_02 -m icmp -H 127.0.0.1 -k пароль     (на обоих концах)
 *   Пока чат работает, в другой консоли: ls -l /tmp/p2pchat.*  - увидите FIFO (тип p).
 *   Показать шифрование: sudo tshark -i lo -f "udp port 5001" -x  (и то же с флагом -n).
 *
 * СБОРКА: sudo apt install libssl-dev;  make -f makefile_06_02.mk
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <termios.h>

#include <openssl/evp.h>
#include <openssl/rand.h>


/* ================================================================== */
/*  ПЕРЕХВАТ СИГНАЛОВ - второстепенная функция программы               */
/*                                                                    */
/*  "Self-pipe trick": обработчик sig_handler() только пишет номер     */
/*  сигнала и pid отправителя в служебный pipe (write() безопасен      */
/*  внутри обработчика). Читающий конец лежит в poll() главного цикла, */
/*  а sig_report() печатает события уже в обычном коде.                */
/*  Перехватываются все сигналы, кроме SIGKILL и SIGSTOP (ядро их      */
/*  не отдаёт); 32 и 33 занимает сама glibc. SA_RESTART не ставится:   */
/*  блокирующие вызовы (open() на FIFO, connect()) прерываются EINTR.  */
/* ================================================================== */

struct sigmsg {
    int   signo;
    pid_t pid;
};

static int sig_pipe[2] = { -1, -1 };

static void sig_handler(int signo, siginfo_t *si, void *ctx)
{
    (void)ctx;
    int saved_errno = errno;

    /* Настоящая аппаратная ошибка (si_code > 0): вернуться из обработчика
     * нельзя - процессор повторит ту же инструкцию. Сигнал от kill имеет
     * si_code <= 0 и обрабатывается как обычный. */
    if ((signo == SIGSEGV || signo == SIGBUS || signo == SIGFPE ||
         signo == SIGILL) && si && si->si_code > 0) {
        static const char msg[] = "\n[сигнал] аппаратная ошибка, аварийный выход\n";
        ssize_t r = write(STDERR_FILENO, msg, sizeof msg - 1);
        (void)r;
        _exit(128 + signo);
    }

    struct sigmsg m = { signo, si ? si->si_pid : 0 };
    ssize_t r = write(sig_pipe[1], &m, sizeof m);
    (void)r;
    errno = saved_errno;
}

/* Возвращает fd для poll() или -1. Вызывается каждым процессом отдельно
 * (после fork), чтобы у каждого был свой служебный pipe. */
static int sig_init(void)
{
    if (pipe2(sig_pipe, O_NONBLOCK | O_CLOEXEC) == -1)
        return -1;
    for (int s = 1; s < NSIG; s++) {
        if (s == SIGKILL || s == SIGSTOP)
            continue;
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_sigaction = sig_handler;
        sigfillset(&sa.sa_mask);
        sa.sa_flags = SA_SIGINFO;       /* SA_SIGINFO даёт pid отправителя */
        sigaction(s, &sa, NULL);
    }
    return sig_pipe[0];
}

static const char *sig_name(int signo, char *buf, size_t n)
{
    const char *abbr = NULL;
#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 32))
    abbr = sigabbrev_np(signo);
#endif
    const char *text = strsignal(signo);
    if (abbr)
        snprintf(buf, n, "SIG%s (%d, %s)", abbr, signo, text ? text : "?");
    else
        snprintf(buf, n, "сигнал %d (%s)", signo, text ? text : "?");
    return buf;
}

/* Печатает накопившиеся сигналы (pid=0 - сигнал от ядра, например Ctrl+C).
 * Возвращает 1, если был запрос на завершение: SIGINT, SIGTERM, SIGHUP,
 * SIGQUIT. Остальные сигналы только выводятся. */
static int sig_report(int fd, const char *who)
{
    int quit = 0;
    struct sigmsg m;
    char buf[128];
    while (read(fd, &m, sizeof m) == (ssize_t)sizeof m) {
        fprintf(stderr, "[сигнал] %s: %s, отправитель pid=%d\n",
                who, sig_name(m.signo, buf, sizeof buf), (int)m.pid);
        if (m.signo == SIGINT || m.signo == SIGTERM ||
            m.signo == SIGHUP || m.signo == SIGQUIT)
            quit = 1;
    }
    return quit;
}

/* ================================================================== */
/*  Шифрование: AES-256-GCM (OpenSSL)                                 */
/* ================================================================== */

#define MAGIC      "P2PC"
#define NONCE_LEN  12
#define TAG_LEN    16
#define HDR_LEN    (4 + NONCE_LEN + TAG_LEN)
#define MAX_MSG    1024
#define MAX_FRAME  (HDR_LEN + MAX_MSG)

static uint8_t g_key[32];
static int     g_crypto = 1;

/* Пароль -> 256-битный ключ (PBKDF2-HMAC-SHA256). Соль фиксирована: у двух
 * пиров нет другого способа заранее договориться о ней, а ключ у них должен
 * получиться одинаковым. */
static int derive_key(const char *pass)
{
    static const unsigned char salt[] = "p2p-chat-salt-v1";
    return PKCS5_PBKDF2_HMAC(pass, (int)strlen(pass), salt, sizeof salt - 1,
                             200000, EVP_sha256(), sizeof g_key, g_key) == 1 ? 0 : -1;
}

/* текст -> кадр "P2PC | nonce | tag | шифртекст". Возвращает длину кадра или -1. */
static int seal(const uint8_t *pt, int ptlen, uint8_t *frame)
{
    uint8_t *nonce = frame + 4;
    uint8_t *tag   = frame + 4 + NONCE_LEN;
    uint8_t *ct    = frame + HDR_LEN;

    memcpy(frame, MAGIC, 4);

    if (!g_crypto) {                        /* режим -n: без шифрования */
        memset(nonce, 0, NONCE_LEN);
        memset(tag, 0, TAG_LEN);
        memcpy(ct, pt, (size_t)ptlen);
        return HDR_LEN + ptlen;
    }

    if (RAND_bytes(nonce, NONCE_LEN) != 1)  /* новый случайный nonce на каждое сообщение */
        return -1;

    int len = 0, total = 0, ok = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, NONCE_LEN, NULL) == 1 &&
        EVP_EncryptInit_ex(ctx, NULL, NULL, g_key, nonce) == 1 &&
        EVP_EncryptUpdate(ctx, ct, &len, pt, ptlen) == 1) {
        total = len;
        if (EVP_EncryptFinal_ex(ctx, ct + total, &len) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, TAG_LEN, tag) == 1) {
            total += len;
            ok = 1;
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    return ok ? HDR_LEN + total : -1;
}

/* кадр -> текст. -1, если кадр чужой, ключ другой или данные изменены
 * по дороге (это проверяет тег GCM). */
static int unseal(const uint8_t *frame, int flen, uint8_t *pt)
{
    if (flen < HDR_LEN || memcmp(frame, MAGIC, 4) != 0)
        return -1;

    const uint8_t *nonce = frame + 4;
    const uint8_t *ct    = frame + HDR_LEN;
    int ctlen = flen - HDR_LEN;

    if (!g_crypto) {
        memcpy(pt, ct, (size_t)ctlen);
        return ctlen;
    }

    uint8_t tag[TAG_LEN];
    memcpy(tag, frame + 4 + NONCE_LEN, TAG_LEN);

    int len = 0, total = 0, ok = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, NONCE_LEN, NULL) == 1 &&
        EVP_DecryptInit_ex(ctx, NULL, NULL, g_key, nonce) == 1 &&
        EVP_DecryptUpdate(ctx, pt, &len, ct, ctlen) == 1) {
        total = len;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, TAG_LEN, tag) == 1 &&
            EVP_DecryptFinal_ex(ctx, pt + total, &len) > 0) {   /* >0 = тег совпал */
            total += len;
            ok = 1;
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    return ok ? total : -1;
}

/* ================================================================== */
/*  Вспомогательное: запись в pipe, сообщения сетевого процесса,       */
/*  разбор строк                                                      */
/* ================================================================== */

static int write_all(int fd, const void *buf, size_t n)
{
    const char *p = buf;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;                  /* EPIPE: читатель ушёл */
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

/* Куда сетевой процесс присылает тексты для экрана (конец pipe "сеть -> интерфейс").
 * Пока не задан, пишем прямо в stderr. */
static int g_out = -1;

/* Печать "через интерфейс": форматирует строку и одним write() отправляет её
 * интерфейсному процессу, а тот выводит на экран. Строка < PIPE_BUF,
 * значит, write атомарен и сообщения не перемешиваются. */
static void say(const char *fmt, ...)
{
    char buf[1536];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf - 1, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if ((size_t)n > sizeof buf - 2) n = (int)sizeof buf - 2;
    buf[n++] = '\n';
    write_all(g_out >= 0 ? g_out : STDERR_FILENO, buf, (size_t)n);
}

typedef int (*line_fn)(const char *line, size_t len, void *ctx);

/* pipe - поток байтов: за один read() может прийти несколько строк или
 * половина строки. Эта функция выделяет из накопленного буфера ПОЛНЫЕ
 * строки (до '\n') и отдаёт их по одной в fn; недочитанный хвост остаётся
 * в буфере. Строки длиннее MAX_MSG режутся. fn вернул != 0 - остановиться. */
static int take_lines(char *buf, size_t *len, line_fn fn, void *ctx)
{
    size_t start = 0;
    int stop = 0;

    while (!stop) {
        size_t avail = *len - start;
        char *nl = memchr(buf + start, '\n', avail > MAX_MSG ? MAX_MSG : avail);
        size_t ll, consume;
        if (nl)                     { ll = (size_t)(nl - (buf + start)); consume = ll + 1; }
        else if (avail >= MAX_MSG)  { ll = consume = MAX_MSG; }
        else break;                 /* строка ещё не дочитана */
        stop = fn(buf + start, ll, ctx);
        start += consume;
    }
    memmove(buf, buf + start, *len - start);
    *len -= start;
    return stop;
}

/* ================================================================== */
/*  Сеть: TCP / UDP / ICMP (работает сетевой процесс)                 */
/* ================================================================== */

enum { P_NONE = 0, P_TCP, P_UDP, P_ICMP };

typedef struct {
    int                proto;
    int                fd;
    struct sockaddr_in peer;
    uint16_t           my_id;       /* наш ICMP-идентификатор: так отсеиваем свои же пакеты */
    uint16_t           my_seq;
} link_t;

struct cfg {
    int         proto;
    int         lport;              /* свой порт (UDP) / порт прослушивания (TCP) */
    int         pport;              /* порт пира */
    const char *host;               /* адрес пира */
};

static const char *proto_name(int p)
{
    return p == P_TCP ? "TCP" : p == P_UDP ? "UDP" : "ICMP";
}

static int resolve(const char *host, int port, struct sockaddr_in *out)
{
    struct addrinfo hints, *res;
    char service[16];
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;     /* тип не важен, нужен только адрес */
    snprintf(service, sizeof service, "%d", port);
    if (getaddrinfo(host, service, &hints, &res) != 0)
        return -1;
    memcpy(out, res->ai_addr, sizeof *out);
    freeaddrinfo(res);
    return 0;
}

static int send_all(int fd, const void *buf, size_t n)
{
    const uint8_t *p = buf;
    while (n) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w < 0) { if (errno == EINTR) continue; return -1; }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

/* 1 - прочитали ровно n байт, 0 - соединение закрыто, -1 - ошибка */
static int recv_all(int fd, void *buf, size_t n)
{
    uint8_t *p = buf;
    while (n) {
        ssize_t r = recv(fd, p, n, 0);
        if (r == 0) return 0;
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        p += r;
        n -= (size_t)r;
    }
    return 1;
}

static uint16_t icmp_checksum(const void *data, size_t n)
{
    const uint8_t *p = data;
    uint32_t sum = 0;
    for (; n > 1; n -= 2, p += 2)
        sum += (uint32_t)(p[0] << 8 | p[1]);
    if (n) sum += (uint32_t)(p[0] << 8);
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return htons((uint16_t)~sum);       /* хранится в сетевом порядке */
}

/* --- TCP: один пир слушает (listen/accept), другой подключается (connect) --- */
static int tcp_open(link_t *l, const char *host, int lport, int pport, int sigfd)
{
    l->fd = socket(AF_INET, SOCK_STREAM, 0);
    if (l->fd == -1) { say("socket: %s", strerror(errno)); return -1; }

    if (host) {                                         /* активная сторона */
        if (resolve(host, pport, &l->peer) == -1) { say("не могу разрешить адрес %s", host); return -1; }
        say("подключаюсь к %s:%d (TCP)...", host, pport);
        if (connect(l->fd, (struct sockaddr *)&l->peer, sizeof l->peer) == -1) {
            if (errno != EINTR) { say("connect: %s", strerror(errno)); return -1; }
            /* Сигнал прервал connect(), но соединение продолжает устанавливаться
             * в фоне: ждём готовности сокета, не забывая про сигналы
             * (Ctrl+C отменяет подключение). */
            struct pollfd w[2] = { { l->fd, POLLOUT, 0 }, { sigfd, POLLIN, 0 } };
            for (;;) {
                if (poll(w, 2, -1) == -1) { if (errno == EINTR) continue; say("poll: %s", strerror(errno)); return -1; }
                if ((w[1].revents & POLLIN) && sig_report(sigfd, "сеть")) return -1;
                if (w[0].revents) break;
            }
            int err = 0;
            socklen_t el = sizeof err;
            getsockopt(l->fd, SOL_SOCKET, SO_ERROR, &err, &el);
            if (err) { say("connect: %s", strerror(err)); return -1; }
        }
    } else {                                            /* пассивная сторона */
        int one = 1;
        setsockopt(l->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

        struct sockaddr_in me = { .sin_family = AF_INET,
                                  .sin_addr.s_addr = htonl(INADDR_ANY),
                                  .sin_port = htons((uint16_t)lport) };
        if (bind(l->fd, (struct sockaddr *)&me, sizeof me) == -1) { say("bind: %s", strerror(errno)); return -1; }
        if (listen(l->fd, 1) == -1) { say("listen: %s", strerror(errno)); return -1; }

        say("жду подключения на TCP-порту %d ...", lport);
        struct pollfd p[2] = { { l->fd, POLLIN, 0 }, { sigfd, POLLIN, 0 } };
        for (;;) {
            if (poll(p, 2, -1) == -1) { if (errno == EINTR) continue; say("poll: %s", strerror(errno)); return -1; }
            if ((p[1].revents & POLLIN) && sig_report(sigfd, "сеть"))
                return -1;                              /* Ctrl+C во время ожидания */
            if (p[0].revents & POLLIN) {
                socklen_t sl = sizeof l->peer;
                int c = accept(l->fd, (struct sockaddr *)&l->peer, &sl);
                if (c == -1) { if (errno == EINTR) continue; say("accept: %s", strerror(errno)); return -1; }
                close(l->fd);                           /* слушающий сокет больше не нужен */
                l->fd = c;
                break;
            }
        }
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &l->peer.sin_addr, ip, sizeof ip);
        say("подключился %s:%d", ip, ntohs(l->peer.sin_port));
    }
    int one = 1;
    setsockopt(l->fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);   /* не копить мелкие сообщения */
    return 0;
}

/* --- UDP: bind на свой порт, sendto на порт пира --- */
static int udp_open(link_t *l, const char *host, int lport, int pport)
{
    l->fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (l->fd == -1) { say("socket: %s", strerror(errno)); return -1; }
    if (resolve(host, pport, &l->peer) == -1) { say("не могу разрешить адрес %s", host); return -1; }

    struct sockaddr_in me = { .sin_family = AF_INET,
                              .sin_addr.s_addr = htonl(INADDR_ANY),
                              .sin_port = htons((uint16_t)lport) };
    if (bind(l->fd, (struct sockaddr *)&me, sizeof me) == -1) { say("bind: %s", strerror(errno)); return -1; }
    say("UDP: слушаю порт %d, пир %s:%d", lport, host, pport);
    return 0;
}

/* --- ICMP: сырой сокет, сообщения едут в поле данных Echo Request --- */
static int icmp_open(link_t *l, const char *host)
{
    l->fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);    /* нужен root / CAP_NET_RAW */
    if (l->fd == -1) {
        say("socket(SOCK_RAW, IPPROTO_ICMP): %s", strerror(errno));
        say("для ICMP запустите через sudo (или: sudo setcap cap_net_raw+ep ./программа)");
        return -1;
    }
    if (resolve(host, 0, &l->peer) == -1) { say("не могу разрешить адрес %s", host); return -1; }

    uint16_t id;
    RAND_bytes((unsigned char *)&id, sizeof id);
    l->my_id = id;
    l->my_seq = 0;
    say("ICMP: пир %s (id=0x%04x)", host, l->my_id);
    return 0;
}

static int link_send(link_t *l, const uint8_t *frame, int flen)
{
    switch (l->proto) {
    case P_TCP: {
        uint16_t n = htons((uint16_t)flen);             /* TCP - поток: добавляем длину кадра */
        if (send_all(l->fd, &n, sizeof n) == -1) return -1;
        return send_all(l->fd, frame, (size_t)flen);
    }
    case P_UDP:
        return sendto(l->fd, frame, (size_t)flen, 0,
                      (struct sockaddr *)&l->peer, sizeof l->peer) == -1 ? -1 : 0;
    case P_ICMP: {
        struct { struct icmphdr h; uint8_t data[MAX_FRAME]; } pkt;
        memset(&pkt, 0, sizeof pkt.h);
        pkt.h.type = ICMP_ECHO;                         /* Echo Request, как у ping */
        pkt.h.code = 0;
        pkt.h.un.echo.id = htons(l->my_id);
        pkt.h.un.echo.sequence = htons(++l->my_seq);
        memcpy(pkt.data, frame, (size_t)flen);
        pkt.h.checksum = 0;
        pkt.h.checksum = icmp_checksum(&pkt, sizeof pkt.h + (size_t)flen);
        /* IP-заголовок добавит ядро */
        return sendto(l->fd, &pkt, sizeof pkt.h + (size_t)flen, 0,
                      (struct sockaddr *)&l->peer, sizeof l->peer) == -1 ? -1 : 0;
    }
    }
    return -1;
}

/* >0 - длина кадра в out, 0 - пакет не наш (игнорируем), -1 - связь закрыта/ошибка */
static int link_recv(link_t *l, uint8_t *out, size_t cap)
{
    switch (l->proto) {
    case P_TCP: {
        uint16_t n;
        int r = recv_all(l->fd, &n, sizeof n);
        if (r <= 0) return -1;
        n = ntohs(n);
        if (n == 0 || n > cap) return -1;
        r = recv_all(l->fd, out, n);
        return r == 1 ? (int)n : -1;
    }
    case P_UDP: {
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        ssize_t n = recvfrom(l->fd, out, cap, 0, (struct sockaddr *)&from, &fl);
        if (n < 0) return errno == EINTR ? 0 : -1;
        if (from.sin_addr.s_addr != l->peer.sin_addr.s_addr ||
            from.sin_port != l->peer.sin_port)
            return 0;                                   /* пакет не от нашего пира */
        return (int)n;
    }
    case P_ICMP: {
        uint8_t buf[2048];
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        ssize_t n = recvfrom(l->fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
        if (n < 0) return errno == EINTR ? 0 : -1;

        size_t iphl = (size_t)(buf[0] & 0x0f) * 4;      /* raw-сокет отдаёт пакет вместе с IP-заголовком */
        if ((size_t)n < iphl + sizeof(struct icmphdr)) return 0;

        struct icmphdr h;
        memcpy(&h, buf + iphl, sizeof h);
        if (from.sin_addr.s_addr != l->peer.sin_addr.s_addr) return 0;
        if (h.type != ICMP_ECHO) return 0;              /* эхо-ответы ядра (type 0) и прочее - мимо */
        if (ntohs(h.un.echo.id) == l->my_id) return 0;  /* это наш же исходящий пакет (loopback) */

        size_t plen = (size_t)n - iphl - sizeof h;
        if (plen > cap) return 0;
        memcpy(out, buf + iphl + sizeof h, plen);
        return (int)plen;
    }
    }
    return -1;
}

/* ================================================================== */
/*  СЕТЕВОЙ ПРОЦЕСС: сокет + шифрование                               */
/*                                                                    */
/*  Читает строки от интерфейса из in_fd -> шифрует -> шлёт по сети;  */
/*  принимает кадры из сети -> расшифровывает -> отправляет текст     */
/*  для экрана интерфейсу в out_fd.                                   */
/* ================================================================== */

static int wk_line(const char *line, size_t len, void *ctx)
{
    link_t *l = ctx;
    if (len == 0) return 0;
    uint8_t frame[MAX_FRAME];
    int fl = seal((const uint8_t *)line, (int)len, frame);
    if (fl < 0 || link_send(l, frame, fl) == -1)
        say("[!] не удалось отправить сообщение: %s", strerror(errno));
    return 0;
}

static int net_worker(int in_fd, int out_fd, const struct cfg *c, int sigfd)
{
    g_out = out_fd;

    link_t l;
    memset(&l, 0, sizeof l);
    l.proto = c->proto;
    l.fd = -1;
    int rc = c->proto == P_TCP ? tcp_open(&l, c->host, c->lport, c->pport, sigfd)
           : c->proto == P_UDP ? udp_open(&l, c->host, c->lport, c->pport)
                               : icmp_open(&l, c->host);
    if (rc == -1) {
        if (l.fd != -1) close(l.fd);
        return 1;
    }

    say("Чат запущен (%s, %s). Пишите сообщения; /quit или Ctrl+C - выход.",
        proto_name(c->proto), g_crypto ? "AES-256-GCM" : "БЕЗ ШИФРОВАНИЯ");

    struct pollfd p[3] = { { in_fd, POLLIN, 0 }, { l.fd, POLLIN, 0 }, { sigfd, POLLIN, 0 } };
    char    acc[4 * MAX_MSG];           /* накопитель строк от интерфейса */
    size_t  acc_len = 0;
    uint8_t frame[MAX_FRAME + 16], plain[MAX_FRAME];

    for (;;) {
        if (poll(p, 3, -1) == -1) {
            if (errno == EINTR) continue;
            say("poll: %s", strerror(errno));
            break;
        }

        if (p[2].revents & POLLIN) {
            if (sig_report(sigfd, "сеть")) { say("[сеть] получен сигнал завершения"); break; }
        }

        if (p[0].revents & (POLLIN | POLLHUP)) {            /* строка от интерфейса */
            ssize_t n = read(in_fd, acc + acc_len, sizeof acc - acc_len);
            if (n < 0) { if (errno == EINTR) continue; break; }
            if (n == 0) break;                              /* интерфейс закрыл pipe -> выходим */
            acc_len += (size_t)n;
            take_lines(acc, &acc_len, wk_line, &l);
        }

        if (p[1].revents & (POLLIN | POLLHUP | POLLERR)) {  /* кадр из сети */
            int fl = link_recv(&l, frame, sizeof frame);
            if (fl < 0) { say("Связь закрыта пиром."); break; }
            if (fl > 0) {
                int n = unseal(frame, fl, plain);
                if (n < 0) {
                    say("[!] не удалось расшифровать/проверить сообщение (чужой пакет, другой ключ или подмена)");
                } else {
                    static const char pre[] = "пир> ";
                    char line[sizeof pre + MAX_FRAME];
                    size_t k = sizeof pre - 1;
                    memcpy(line, pre, k);
                    for (int i = 0; i < n; i++) {           /* убираем управляющие символы */
                        unsigned char b = plain[i];
                        line[k++] = ((b < 32 && b != '\t') || b == 127) ? '?' : (char)b;
                    }
                    say("%.*s", (int)k, line);
                }
            }
        }
    }

    close(l.fd);
    return 0;
}

/* ================================================================== */
/*  ИНТЕРФЕЙСНЫЙ ПРОЦЕСС: клавиатура и экран                          */
/*                                                                    */
/*  Строки с клавиатуры -> pipe "интерфейс -> сеть" (to_net).         */
/*  Всё, что пришло по pipe "сеть -> интерфейс" (from_net), печатает  */
/*  на экран.                                                         */
/* ================================================================== */

struct ui_ctx {
    int to_net;
    int quit;
};

static void ui_redraw(const char *inbuf, size_t inlen)
{
    fputs("\r\033[2K> ", stdout);
    if (inlen > 0)
        fwrite(inbuf, 1, inlen, stdout);
    fflush(stdout);
}

static void ui_main(int to_net, int from_net, int sigfd)
{
    struct termios orig, raw;
    int is_tty = isatty(STDIN_FILENO);

    if (is_tty && tcgetattr(STDIN_FILENO, &orig) == 0) {
        raw = orig;
        raw.c_lflag &= ~(tcflag_t)(ICANON | ECHO);
        raw.c_cc[VMIN]  = 1;
        raw.c_cc[VTIME] = 0;
        tcsetattr(STDIN_FILENO, TCSANOW, &raw);
    }

    char inbuf[MAX_MSG];
    size_t inlen = 0;

    if (is_tty)
        ui_redraw(inbuf, inlen);

    struct pollfd fds[3] = {
        { .fd = sigfd,        .events = POLLIN },
        { .fd = STDIN_FILENO, .events = POLLIN },
        { .fd = from_net,     .events = POLLIN },
    };

    int quit = 0;
    while (!quit) {
        int r = poll(fds, 3, -1);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        if (fds[0].revents & POLLIN) {
            if (sig_report(sigfd, "UI"))
                break;
        }

        if (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            char ch_buf[256];
            ssize_t n = read(STDIN_FILENO, ch_buf, sizeof ch_buf);
            if (n <= 0)
                break;

            for (ssize_t i = 0; i < n; i++) {
                unsigned char c = (unsigned char)ch_buf[i];

                if (c == '\r' || c == '\n') {
                    if (is_tty) {
                        fputs("\r\033[2K", stdout);
                        fflush(stdout);
                    }
                    if (inlen == 5 && memcmp(inbuf, "/quit", 5) == 0) {
                        quit = 1;
                        break;
                    }
                    if (inlen > 0) {
                        if (is_tty) {
                            fputs("я> ", stdout);
                            fwrite(inbuf, 1, inlen, stdout);
                            fputc('\n', stdout);
                        }
                        inbuf[inlen] = '\n';
                        if (write_all(to_net, inbuf, inlen + 1) < 0) {
                            quit = 1;
                            break;
                        }
                        inlen = 0;
                    }
                    if (is_tty)
                        ui_redraw(inbuf, inlen);

                } else if (c == 0x7f || c == '\b') { /* Backspace */
                    if (inlen > 0) {
                        /* Учёт многобайтовых символов UTF-8 (кириллица) */
                        while (inlen > 0 && ((unsigned char)inbuf[inlen - 1] & 0xC0) == 0x80)
                            inlen--;
                        if (inlen > 0)
                            inlen--;
                        if (is_tty)
                            ui_redraw(inbuf, inlen);
                    }

                } else if (c == 0x04 && inlen == 0) { /* Ctrl+D на пустой строке */
                    quit = 1;
                    break;

                } else if (c >= 0x20 && inlen + 1 < sizeof inbuf) {
                    inbuf[inlen++] = (char)c;
                    if (is_tty) {
                        fputc(c, stdout);
                        fflush(stdout);
                    }
                }
            }
        }

        if (fds[2].revents & (POLLIN | POLLHUP | POLLERR)) {
            char netbuf[MAX_MSG];
            ssize_t n = read(from_net, netbuf, sizeof netbuf);
            if (n <= 0)
                break;

            if (is_tty)
                fputs("\r\033[2K", stdout);

            fwrite(netbuf, 1, (size_t)n, stdout);

            if (is_tty)
                ui_redraw(inbuf, inlen);
            else
                fflush(stdout);
        }
    }

    if (is_tty) {
        fputs("\r\033[2K", stdout);
        fflush(stdout);
        tcsetattr(STDIN_FILENO, TCSANOW, &orig);
    }
}


/*
static int ui_line(const char *line, size_t len, void *ctx)
{
    struct ui_ctx *u = ctx;
    if (len == 5 && memcmp(line, "/quit", 5) == 0) { u->quit = 1; return 1; }
    if (len == 0) return 0;

    char out[MAX_MSG + 1];
    memcpy(out, line, len);
    out[len] = '\n';
    if (write_all(u->to_net, out, len + 1) == -1) {
        fputs("[интерфейс] сетевой процесс недоступен\n", stderr);
        u->quit = 1;
        return 1;
    }
    return 0;
}

static void ui_main(int to_net, int from_net, int sigfd)
{
    struct pollfd p[3] = { { STDIN_FILENO, POLLIN, 0 }, { from_net, POLLIN, 0 }, { sigfd, POLLIN, 0 } };
    char   ib[4 * MAX_MSG];
    size_t ilen = 0;
    char   buf[4096];
    struct ui_ctx u = { to_net, 0 };

    while (!u.quit) {
        if (poll(p, 3, -1) == -1) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }

        if (p[2].revents & POLLIN) {
            if (sig_report(sigfd, "интерфейс")) { puts("[интерфейс] получен сигнал завершения"); break; }
        }

        if (p[0].revents & (POLLIN | POLLHUP)) {            
            ssize_t n = read(STDIN_FILENO, ib + ilen, sizeof ib - ilen);
            if (n < 0) { if (errno == EINTR) continue; perror("read"); break; }
            if (n == 0) break;                              
            ilen += (size_t)n;
            take_lines(ib, &ilen, ui_line, &u);
        }

        if (p[1].revents & (POLLIN | POLLHUP)) {            
            ssize_t n = read(from_net, buf, sizeof buf);
            if (n < 0) { if (errno == EINTR) continue; break; }
            if (n == 0) { puts("[интерфейс] сетевой процесс завершился"); break; }
            fwrite(buf, 1, (size_t)n, stdout);
            fflush(stdout);
        }
    }
}

*/

/* Ждём завершения сетевого процесса. Обычно он сам выходит, увидев EOF
 * в pipe. Если застрял (например, в accept) - сначала просим через SIGTERM
 * (его перехват сигналов это обработает), а если и это не помогло -
 * SIGKILL, чтобы родитель не завис в waitpid() навсегда. */
static void reap_worker(pid_t pid)
{
    for (int i = 0; i < 20; i++) {
        if (waitpid(pid, NULL, WNOHANG) == pid) return;
        usleep(50000);
    }
    kill(pid, SIGTERM);
    for (int i = 0; i < 20; i++) {
        if (waitpid(pid, NULL, WNOHANG) == pid) return;
        usleep(50000);
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, NULL, 0) == -1 && errno == EINTR)
        ;
}

/* ================================================================== */
/*  Разбор параметров (выполняется до fork, в интерфейсном процессе)  */
/* ================================================================== */

static void usage(const char *p)
{
    fprintf(stderr,
        "Использование:\n"
        "  %s -m tcp  -L <порт>                      ждать подключения\n"
        "  %s -m tcp  -H <адрес> -P <порт>           подключиться\n"
        "  %s -m udp  -L <свой порт> -H <адрес> -P <порт пира>\n"
        "  %s -m icmp -H <адрес>                     (нужен root)\n"
        "Опции: -k <пароль>  -n (без шифрования)  -h\n"
        "Без -m протокол выбирается интерактивно.\n", p, p, p, p);
}

/* Вопрос пользователю. Читаем через read(), а не stdio, чтобы не "съесть"
 * лишнего из stdin - дальше его читает основной цикл. */
static void ask(const char *q, char *buf, size_t n)
{
    size_t i = 0;
    char ch;
    printf("%s", q);
    fflush(stdout);
    while (read(STDIN_FILENO, &ch, 1) == 1 && ch != '\n')
        if (i + 1 < n) buf[i++] = ch;
    buf[i] = '\0';
}

/* 0 - всё в порядке; 1 - ошибка; 2 - показана справка */
static int configure(int argc, char **argv, struct cfg *c)
{
    int   opt;
    char *pass = NULL;
    char  tmp[128];
    static char hostbuf[128];

    memset(c, 0, sizeof *c);
    while ((opt = getopt(argc, argv, "m:L:H:P:k:nh")) != -1) {
        switch (opt) {
        case 'm':
            c->proto = !strcmp(optarg, "tcp") ? P_TCP : !strcmp(optarg, "udp") ? P_UDP :
                       !strcmp(optarg, "icmp") ? P_ICMP : P_NONE;
            if (c->proto == P_NONE) { usage(argv[0]); return 1; }
            break;
        case 'L': c->lport = atoi(optarg); break;
        case 'H': c->host = optarg; break;
        case 'P': c->pport = atoi(optarg); break;
        case 'k': pass = optarg; break;
        case 'n': g_crypto = 0; break;
        case 'h': usage(argv[0]); return 2;
        default:  usage(argv[0]); return 1;
        }
    }

    /* выбор протокола */
    if (c->proto == P_NONE) {
        puts("Выберите протокол:\n  1) TCP\n  2) UDP\n  3) ICMP (нужен root)");
        ask("> ", tmp, sizeof tmp);
        int v = atoi(tmp);
        c->proto = v == 1 ? P_TCP : v == 2 ? P_UDP : v == 3 ? P_ICMP : P_NONE;
        if (c->proto == P_NONE) { fputs("неверный выбор\n", stderr); return 1; }
    }

    /* недостающие параметры спрашиваем */
    if (c->proto == P_TCP && !c->host && !c->lport) {
        ask("Адрес пира (пусто = ждать подключения): ", hostbuf, sizeof hostbuf);
        if (hostbuf[0]) c->host = hostbuf;
    }
    if (c->proto != P_TCP && !c->host) {
        ask("Адрес пира: ", hostbuf, sizeof hostbuf);
        c->host = hostbuf;
    }
    if (c->proto == P_UDP && !c->lport) { ask("Свой порт: ", tmp, sizeof tmp); c->lport = atoi(tmp); }
    if (c->proto == P_TCP && !c->host && !c->lport) { ask("Порт для прослушивания: ", tmp, sizeof tmp); c->lport = atoi(tmp); }
    if (c->proto != P_ICMP && c->host && !c->pport) { ask("Порт пира: ", tmp, sizeof tmp); c->pport = atoi(tmp); }

    if ((c->proto == P_UDP && (!c->lport || !c->pport || !c->host)) ||
        (c->proto == P_TCP && !(c->lport || (c->host && c->pport))) ||
        (c->proto == P_ICMP && !c->host)) {
        usage(argv[0]);
        return 1;
    }

    /* ключ */
    if (g_crypto) {
        if (!pass) pass = getpass("Общий пароль (одинаковый у обоих): ");
        if (!pass || !*pass || derive_key(pass) == -1) { fputs("ошибка ключа\n", stderr); return 1; }
    } else {
        puts("!!! ШИФРОВАНИЕ ВЫКЛЮЧЕНО (-n): сообщения идут открытым текстом !!!");
    }
    return 0;
}

/* ================================================================== */
/*  Открытие FIFO                                                     */
/* ================================================================== */

/* Признак: потомок уже завершился и забран waitpid() */
static int g_child_gone = 0;

/* open() на FIFO блокируется до появления второй стороны. Если пришёл сигнал,
 * open() вернёт -1/EINTR. Тогда: запрос на завершение -> отказываемся;
 * иначе (например, SIGCHLD) проверяем, не умер ли второй процесс (child > 0),
 * и ждём дальше. (Сигнал в микроскопическом окне прямо перед входом в open()
 * ожидание не прервёт - достаточно послать сигнал ещё раз.) */
static int open_fifo(const char *path, int flags, int sigfd, const char *who, pid_t child)
{
    for (;;) {
        int fd = open(path, flags);
        if (fd != -1)
            return fd;
        if (errno != EINTR) {
            perror("open");
            return -1;
        }
        if (sig_report(sigfd, who)) {
            fprintf(stderr, "[%s] получен сигнал завершения во время ожидания FIFO\n", who);
            return -1;
        }
        if (child > 0 && waitpid(child, NULL, WNOHANG) == child) {
            g_child_gone = 1;
            fprintf(stderr, "[%s] сетевой процесс завершился до подключения\n", who);
            return -1;
        }
    }
}

/* ================================================================== */
/*  main: именованные pipe (FIFO) + fork                              */
/* ================================================================== */

int main(int argc, char **argv)
{
    struct cfg c;
    int rc = configure(argc, argv, &c);
    if (rc) return rc == 2 ? 0 : 1;

    /* Личный каталог (права 0700) и два FIFO с правами 0600 */
    char dir[] = "/tmp/p2pchat.XXXXXX";
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 1; }

    char u2n[96], n2u[96];
    snprintf(u2n, sizeof u2n, "%s/ui2net", dir);
    snprintf(n2u, sizeof n2u, "%s/net2ui", dir);
    if (mkfifo(u2n, 0600) == -1 || mkfifo(n2u, 0600) == -1) {
        perror("mkfifo");
        rmdir(dir);
        return 1;
    }
    printf("[интерфейс] FIFO: %s  и  %s\n", u2n, n2u);
    fflush(stdout);

    pid_t pid = fork();
    if (pid == -1) {
        perror("fork");
        unlink(u2n); unlink(n2u); rmdir(dir);
        return 1;
    }

    if (pid == 0) {                     /* ---------- СЕТЬ (потомок) ---------- */
        int sigfd = sig_init();
        if (sigfd == -1) { perror("sig_init"); _exit(1); }
        /* Порядок открытия такой же, как у интерфейса: сначала ui2net, потом net2ui */
        int in_fd = open_fifo(u2n, O_RDONLY, sigfd, "сеть", 0);
        if (in_fd == -1) _exit(1);
        int out_fd = open_fifo(n2u, O_WRONLY, sigfd, "сеть", 0);
        if (out_fd == -1) _exit(1);
        _exit(net_worker(in_fd, out_fd, &c, sigfd));
    }

    /* ---------- ИНТЕРФЕЙС (родитель) ---------- */
    int sigfd = sig_init();
    if (sigfd == -1) { perror("sig_init"); return 1; }

    int to_net = open_fifo(u2n, O_WRONLY, sigfd, "интерфейс", pid);
    int from_net = to_net == -1 ? -1 : open_fifo(n2u, O_RDONLY, sigfd, "интерфейс", pid);

    if (to_net != -1 && from_net != -1) {
        printf("[интерфейс %d] сетевой процесс %d, связь через именованные pipe (FIFO)\n", getpid(), pid);
        fflush(stdout);
        ui_main(to_net, from_net, sigfd);
    }

    if (to_net != -1) close(to_net);    /* сетевой процесс увидит EOF и завершится */
    if (from_net != -1) close(from_net);
    if (!g_child_gone) reap_worker(pid);

    unlink(u2n);                        /* убираем FIFO из файловой системы */
    unlink(n2u);
    rmdir(dir);
    puts("[интерфейс] выход, FIFO удалены");
    return 0;
}
