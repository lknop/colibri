/* Server HTTP/1.1 minimale, header-only, + helper per il protocollo OpenAI-compat.
 * BLOCCANTE e a UNA connessione alla volta, di proposito: il motore decodifica una
 * sola sequenza, quindi servire una richiesta alla volta non e' un compromesso ma
 * l'architettura onesta — niente event loop, niente thread, niente TLS.
 * Bind su 127.0.0.1: solo locale. Solo POSIX, zero dipendenze. */
#ifndef HTTP_H
#define HTTP_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <strings.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* ---- hbuf: buffer di testo che cresce (le risposte non hanno taglia nota) ---- */
typedef struct { char *s; size_t n, cap; } hbuf;
static void hb_need(hbuf *b, size_t extra){
    if (b->n + extra + 1 <= b->cap) return;
    size_t nc = b->cap ? b->cap : 256;
    while (nc < b->n + extra + 1) nc *= 2;
    b->s = (char *)realloc(b->s, nc); if (!b->s){ fprintf(stderr, "OOM hbuf\n"); exit(1); }
    b->cap = nc;
}
static void hb_put(hbuf *b, const char *s, size_t n){ hb_need(b, n); memcpy(b->s + b->n, s, n); b->n += n; b->s[b->n] = 0; }
static void hb_str(hbuf *b, const char *s){ hb_put(b, s, strlen(s)); }
static void hb_fmt(hbuf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void hb_fmt(hbuf *b, const char *fmt, ...){
    va_list ap, ap2; va_start(ap, fmt); va_copy(ap2, ap);
    int need = vsnprintf(NULL, 0, fmt, ap); va_end(ap);
    if (need < 0){ va_end(ap2); return; }
    hb_need(b, (size_t)need);
    vsnprintf(b->s + b->n, (size_t)need + 1, fmt, ap2); va_end(ap2);
    b->n += (size_t)need;
}
static void hb_reset(hbuf *b){ b->n = 0; if (b->s) b->s[0] = 0; }
static void hb_free(hbuf *b){ free(b->s); b->s = NULL; b->n = b->cap = 0; }

/* stringa JSON: contenuto escapato tra virgolette (l'UTF-8 passa com'e') */
static void hb_jstr(hbuf *b, const char *s, size_t n){
    hb_put(b, "\"", 1);
    for (size_t i = 0; i < n; i++){
        unsigned char c = (unsigned char)s[i];
        switch (c){
            case '"':  hb_put(b, "\\\"", 2); break;
            case '\\': hb_put(b, "\\\\", 2); break;
            case '\n': hb_put(b, "\\n", 2);  break;
            case '\r': hb_put(b, "\\r", 2);  break;
            case '\t': hb_put(b, "\\t", 2);  break;
            default:
                if (c < 0x20) hb_fmt(b, "\\u%04x", c);
                else hb_put(b, (const char *)&c, 1);
        }
    }
    hb_put(b, "\"", 1);
}

/* streaming UTF-8: quanti byte di s[0..n) formano sequenze COMPLETE? Un token puo'
 * finire a meta' carattere: si manda il prefisso valido, il resto (max 3 byte) si
 * tiene per il pezzo successivo — un chunk JSON con UTF-8 troncato e' illegale. */
static size_t u8_complete(const char *s, size_t n){
    if (!n) return 0;
    size_t i = n, back = 0;
    while (i > 0 && back < 4 && ((unsigned char)s[i-1] & 0xC0) == 0x80){ i--; back++; }
    if (i == 0) return n;                     /* soli continuation byte: input gia' sporco, passa */
    unsigned char c = (unsigned char)s[i-1]; size_t need;
    if      (c < 0x80)         need = 1;
    else if ((c & 0xE0)==0xC0) need = 2;
    else if ((c & 0xF0)==0xE0) need = 3;
    else if ((c & 0xF8)==0xF0) need = 4;
    else                       need = 1;      /* byte illegale: passa com'e' */
    return (n - i + 1 >= need) ? n : i - 1;
}

/* ---- trasporto ---- */
static int http_listen(int port){
    int fd = socket(AF_INET, SOCK_STREAM, 0); if (fd < 0) return -1;
    int one = 1; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons((unsigned short)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);          /* SOLO 127.0.0.1 */
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0){ close(fd); return -1; }
    if (listen(fd, 8) < 0){ close(fd); return -1; }
    signal(SIGPIPE, SIG_IGN);        /* client che chiude a meta' stream: write()=-1, non crash */
    return fd;
}

static int http_write_all(int fd, const void *buf, size_t n){
    const char *p = (const char *)buf;
    while (n){
        ssize_t w = write(fd, p, n);
        if (w <= 0){ if (w < 0 && errno == EINTR) continue; return -1; }
        p += w; n -= (size_t)w;
    }
    return 0;
}

#define HTTP_MAX_HDR  (64u * 1024)
#define HTTP_MAX_BODY (32u << 20)
typedef struct { char method[8]; char path[512]; char *body; size_t blen; } hreq;

/* legge e parsa UNA richiesta. Ritorna 0=ok, -1=chiudi senza rispondere,
 * altrimenti il codice HTTP dell'errore da mandare (400/411/413/431).
 * Gestisce Content-Length (frammentato) e Expect: 100-continue (curl e vari SDK
 * lo mandano sui body grossi e SI BLOCCANO senza il 100). Niente chunked: 411. */
static int http_read_req(int fd, hreq *r){
    memset(r, 0, sizeof *r);
    static char hdr[HTTP_MAX_HDR + 1];       /* una richiesta alla volta: puo' essere static */
    size_t hn = 0; char *end = NULL;
    while (!end){
        if (hn >= HTTP_MAX_HDR) return 431;
        ssize_t k = read(fd, hdr + hn, HTTP_MAX_HDR - hn);
        if (k <= 0){ if (k < 0 && errno == EINTR) continue; return -1; }
        hn += (size_t)k; hdr[hn] = 0;
        end = strstr(hdr, "\r\n\r\n");
    }
    if (sscanf(hdr, "%7s %511s", r->method, r->path) != 2) return 400;
    long clen = 0; int expect100 = 0, chunked = 0;
    for (char *ln = strstr(hdr, "\r\n"); ln && ln < end; ){
        ln += 2; char *le = strstr(ln, "\r\n"); if (!le || le > end) break;
        if      (!strncasecmp(ln, "content-length:", 15))    clen = strtol(ln + 15, NULL, 10);
        else if (!strncasecmp(ln, "transfer-encoding:", 18)) chunked = 1;
        else if (!strncasecmp(ln, "expect:", 7))             expect100 = 1;
        ln = le;
    }
    if (chunked) return 411;
    if (clen < 0 || (size_t)clen > HTTP_MAX_BODY) return 413;
    if (expect100 && http_write_all(fd, "HTTP/1.1 100 Continue\r\n\r\n", 25) < 0) return -1;
    size_t have = hn - (size_t)(end + 4 - hdr);              /* corpo gia' arrivato coi header */
    if (have > (size_t)clen) have = (size_t)clen;
    r->body = (char *)malloc((size_t)clen + 1); if (!r->body) return 413;
    memcpy(r->body, end + 4, have);
    while (have < (size_t)clen){
        ssize_t k = read(fd, r->body + have, (size_t)clen - have);
        if (k <= 0){ if (k < 0 && errno == EINTR) continue; free(r->body); r->body = NULL; return -1; }
        have += (size_t)k;
    }
    r->body[clen] = 0; r->blen = (size_t)clen;
    return 0;
}

static const char *http_status_txt(int code){
    switch (code){
        case 200: return "OK";            case 204: return "No Content";
        case 400: return "Bad Request";   case 404: return "Not Found";
        case 411: return "Length Required"; case 413: return "Payload Too Large";
        case 431: return "Request Header Fields Too Large";
        default:  return "Error";
    }
}
/* CORS aperto: il server ascolta solo su 127.0.0.1, il permissivo qui abilita le UI web locali */
#define HTTP_CORS "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: Content-Type, Authorization\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\n"

static int http_send(int fd, int code, const char *ctype, const char *body, size_t blen){
    hbuf h = {0};
    hb_fmt(&h, "HTTP/1.1 %d %s\r\n" HTTP_CORS "Content-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
           code, http_status_txt(code), ctype, blen);
    int rc = http_write_all(fd, h.s, h.n);
    if (rc == 0 && blen) rc = http_write_all(fd, body, blen);
    hb_free(&h); return rc;
}
static int http_send_json(int fd, int code, const char *json){ return http_send(fd, code, "application/json", json, strlen(json)); }

static int http_sse_start(int fd){
    const char *h = "HTTP/1.1 200 OK\r\n" HTTP_CORS
                    "Content-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
    return http_write_all(fd, h, strlen(h));
}
static int http_sse_json(int fd, const char *json){       /* un evento: data: {...}\n\n */
    hbuf b = {0}; hb_str(&b, "data: "); hb_str(&b, json); hb_str(&b, "\n\n");
    int rc = http_write_all(fd, b.s, b.n); hb_free(&b); return rc;
}

/* ---- protocollo OpenAI-compat ---- */
/* errore nel formato che gli SDK sanno leggere: {"error":{"message","type"}} */
static int oai_error(int fd, int code, const char *type, const char *msg){
    hbuf b = {0};
    hb_str(&b, "{\"error\":{\"message\":"); hb_jstr(&b, msg, strlen(msg));
    hb_fmt(&b, ",\"type\":\"%s\",\"code\":null}}", type);
    int rc = http_send_json(fd, code, b.s); hb_free(&b); return rc;
}

/* chunk di chat.completion.chunk in out (riusato tra i token: azzerato, non riallocato).
 * role/content/finish opzionali (NULL = assenti). */
static void oai_chunk(hbuf *out, const char *id, long created, const char *model,
                      const char *role, const char *content, size_t clen, const char *finish){
    hb_reset(out);
    hb_fmt(out, "{\"id\":\"%s\",\"object\":\"chat.completion.chunk\",\"created\":%ld,\"model\":", id, created);
    hb_jstr(out, model, strlen(model));
    hb_str(out, ",\"choices\":[{\"index\":0,\"delta\":{");
    if (role) hb_fmt(out, "\"role\":\"%s\"", role);
    if (content){ if (role) hb_str(out, ","); hb_str(out, "\"content\":"); hb_jstr(out, content, clen); }
    hb_str(out, "},\"logprobs\":null,\"finish_reason\":");
    if (finish) hb_fmt(out, "\"%s\"", finish); else hb_str(out, "null");
    hb_str(out, "}]}");
}

/* risposta NON in streaming: l'oggetto chat.completion completo */
static void oai_completion(hbuf *out, const char *id, long created, const char *model,
                           const char *content, size_t clen, const char *finish,
                           int ptok, int ctok){
    hb_reset(out);
    hb_fmt(out, "{\"id\":\"%s\",\"object\":\"chat.completion\",\"created\":%ld,\"model\":", id, created);
    hb_jstr(out, model, strlen(model));
    hb_str(out, ",\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":");
    hb_jstr(out, content, clen);
    hb_fmt(out, "},\"logprobs\":null,\"finish_reason\":\"%s\"}],"
                "\"usage\":{\"prompt_tokens\":%d,\"completion_tokens\":%d,\"total_tokens\":%d}}",
           finish, ptok, ctok, ptok + ctok);
}

/* chunk finale di usage (solo se il client chiede stream_options.include_usage) */
static void oai_usage_chunk(hbuf *out, const char *id, long created, const char *model, int ptok, int ctok){
    hb_reset(out);
    hb_fmt(out, "{\"id\":\"%s\",\"object\":\"chat.completion.chunk\",\"created\":%ld,\"model\":", id, created);
    hb_jstr(out, model, strlen(model));
    hb_fmt(out, ",\"choices\":[],\"usage\":{\"prompt_tokens\":%d,\"completion_tokens\":%d,\"total_tokens\":%d}}",
           ptok, ctok, ptok + ctok);
}

#endif
