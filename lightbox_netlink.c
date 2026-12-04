#include "lightbox.h"

/*
 * rtnetlink: what lightbox asks of the kernel's configuration of interfaces,
 * addresses and routes, over a netlink socket, where until 0.7 it ran ip and
 * nsenter (ROADMAP 7.2). Each request is one message; the kernel answers it
 * before sendto returns, with an acknowledgement or an errno, or with what
 * was asked for.
 *
 * A message is a header, the header of its kind (an interface's, an
 * address's or a route's) and attributes: a length, a type and a value,
 * each starting at a multiple of 4 bytes. A nested attribute holds others.
 */

#define RTNL_REQUEST_MAX 512        /* the longest request, the veth pair's, is about 100 bytes */
#define RTNL_REPLY_MAX   32768      /* the most the kernel puts into one read of a dump */
#define RTNL_NEST_MAX    4

static uint32_t align4(uint32_t n) { return (n + 3u) & ~3u; }

struct rtnl_req {
    uint32_t words[RTNL_REQUEST_MAX / 4];   /* the message; words, so that its headers are aligned */
    uint32_t len;
    uint32_t nest[RTNL_NEST_MAX];           /* where each open nested attribute starts */
    int      depth;
    bool     cut;                           /* it did not fit, and is not sent */
};

static uint8_t *req_bytes(struct rtnl_req *r) { return (uint8_t *)r->words; }

static void req_raw(struct rtnl_req *r, const void *data, uint32_t len) {
    uint32_t end = align4(r->len + len);
    if (r->cut || len > RTNL_REQUEST_MAX || end > RTNL_REQUEST_MAX) {
        r->cut = true;
        return;
    }
    lc_bytes_copy(req_bytes(r) + r->len, data, len);
    lc_bytes_fill(req_bytes(r) + r->len + len, 0, end - r->len - len);
    r->len = end;
}

static void req_begin(struct rtnl_req *r, uint16_t type, uint16_t flags, const void *head, uint32_t head_len) {
    r->len = 0;
    r->depth = 0;
    r->cut = false;
    lc_nlmsghdr h = { .type = type, .flags = (uint16_t)(NLM_F_REQUEST | flags) };
    req_raw(r, &h, sizeof(h));
    req_raw(r, head, head_len);
}

static void req_attr(struct rtnl_req *r, uint16_t type, const void *data, uint32_t len) {
    if (len > 0xffffu - sizeof(lc_rtattr)) {
        r->cut = true;
        return;
    }
    lc_rtattr a = { .length = (uint16_t)(sizeof(a) + len), .type = type };
    req_raw(r, &a, sizeof(a));
    req_raw(r, data, len);
}

/* a name, with its end, as ip gives one */
static void req_string(struct rtnl_req *r, uint16_t type, const char *s) {
    req_attr(r, type, s, (uint32_t)lc_string_length(s) + 1);
}

/* text without its end, as ip gives an alias */
static void req_text(struct rtnl_req *r, uint16_t type, const char *s) {
    req_attr(r, type, s, (uint32_t)lc_string_length(s));
}

static void req_u32(struct rtnl_req *r, uint16_t type, uint32_t value) {
    req_attr(r, type, &value, sizeof(value));
}

static void req_u8(struct rtnl_req *r, uint16_t type, uint8_t value) {
    req_attr(r, type, &value, sizeof(value));
}

/* an IPv4 address, in the order of its bytes on the wire */
static void req_ipv4(struct rtnl_req *r, uint16_t type, uint32_t addr) {
    uint8_t b[4] = { (uint8_t)(addr >> 24), (uint8_t)(addr >> 16), (uint8_t)(addr >> 8), (uint8_t)addr };
    req_attr(r, type, b, sizeof(b));
}

static void req_nest(struct rtnl_req *r, uint16_t type) {
    if (r->depth == RTNL_NEST_MAX) {
        r->cut = true;
        return;
    }
    r->nest[r->depth++] = r->len;
    lc_rtattr a = { .length = 0, .type = type };
    req_raw(r, &a, sizeof(a));
}

/* the nested attribute's length: all that was put in since it was opened */
static void req_nest_end(struct rtnl_req *r) {
    if (r->depth == 0) {
        r->cut = true;
        return;
    }
    uint32_t at = r->nest[--r->depth];
    if (r->cut || r->len - at > 0xffffu)
        return;
    uint16_t len = (uint16_t)(r->len - at);
    lc_bytes_copy(req_bytes(r) + at, &len, sizeof(len));
}

/* ─── Answers ───────────────────────────────────────────────────────────── */

/* What reads an answer that is not an acknowledgement: 0, or minus an errno. */
typedef int (*rtnl_reader)(uint16_t type, const uint8_t *payload, uint32_t len, void *ctx);

static uint32_t reply_words[RTNL_REPLY_MAX / 4];

/*
 * Send the request and read what answers it: 0 for an acknowledgement or the
 * end of a dump, minus the errno the kernel refused it with, or what the
 * reader said of an answer. Answers to an earlier request, by their sequence
 * number, are passed over.
 */
static int rtnl_talk(rtnl *nl, struct rtnl_req *r, rtnl_reader read, void *ctx) {
    if (r->cut || r->depth != 0)
        return -LC_ERR_INVAL;
    lc_nlmsghdr h;
    lc_bytes_copy(&h, req_bytes(r), sizeof(h));
    h.length = r->len;
    h.sequence = ++nl->seq;
    lc_bytes_copy(req_bytes(r), &h, sizeof(h));
    bool one_answer = !(h.flags & NLM_F_ACK) && (h.flags & NLM_F_DUMP) != NLM_F_DUMP;

    lc_sockaddr_nl kernel = { .family = LC_AF_NETLINK };
    lc_result sent;
    do
        sent = lc_socket_send_to_sockaddr(nl->fd, r->words, r->len, 0, &kernel, sizeof(kernel));
    while (sent.error == LC_ERR_INTR);
    if (sent.error)
        return -sent.error;

    const uint8_t *reply = (const uint8_t *)reply_words;
    int result = 0;
    for (;;) {
        lc_result got;
        do
            got = lc_socket_receive_from_sockaddr(nl->fd, reply_words, sizeof(reply_words), 0, NULL, NULL);
        while (got.error == LC_ERR_INTR);
        if (got.error)
            return -got.error;
        if (got.value == 0)
            return -LC_ERR_INVAL;
        uint32_t end = (uint32_t)got.value, at = 0;
        while (end - at >= sizeof(lc_nlmsghdr)) {
            lc_nlmsghdr m;
            lc_bytes_copy(&m, reply + at, sizeof(m));
            if (m.length < sizeof(m) || m.length > end - at)
                return -LC_ERR_INVAL;      /* an answer cut short */
            const uint8_t *payload = reply + at + sizeof(m);
            uint32_t len = m.length - (uint32_t)sizeof(m);
            at = align4(m.length) > end - at ? end : at + align4(m.length);
            if (m.sequence != h.sequence)
                continue;
            if (m.type == NLMSG_ERROR || m.type == NLMSG_DONE) {
                int32_t err = 0;
                if (len >= sizeof(err))
                    lc_bytes_copy(&err, payload, sizeof(err));
                return err < 0 ? (int)err : result;
            }
            if (read && result == 0)
                result = read(m.type, payload, len, ctx);
            if (one_answer && !(m.flags & NLM_F_MULTI))
                return result;
        }
    }
}

/* The value of the first attribute of this type among len bytes of them, and
 * its length in *alen; NULL when there is none. */
static const uint8_t *attr_find(const uint8_t *attrs, uint32_t len, uint16_t type, uint32_t *alen) {
    uint32_t at = 0;
    while (len - at >= sizeof(lc_rtattr)) {
        lc_rtattr a;
        lc_bytes_copy(&a, attrs + at, sizeof(a));
        if (a.length < sizeof(a) || a.length > len - at)
            return NULL;
        if ((a.type & 0x3fffu) == type) {      /* without the nested and byte-order bits */
            *alen = a.length - (uint32_t)sizeof(a);
            return attrs + at + sizeof(a);
        }
        if (align4(a.length) > len - at)
            return NULL;
        at += align4(a.length);
    }
    return NULL;
}

/* Text of an attribute, with or without its end, into out; false when there
 * is none or it does not fit. */
static bool attr_text(const uint8_t *attrs, uint32_t len, uint16_t type, char *out, size_t max) {
    uint32_t alen = 0;
    const uint8_t *v = attr_find(attrs, len, type, &alen);
    if (!v || max == 0)
        return false;
    while (alen > 0 && v[alen - 1] == '\0')
        alen--;
    if (alen >= max)
        return false;
    lc_bytes_copy(out, v, alen);
    out[alen] = '\0';
    return true;
}

static bool attr_u32(const uint8_t *attrs, uint32_t len, uint16_t type, uint32_t *value) {
    uint32_t alen = 0;
    const uint8_t *v = attr_find(attrs, len, type, &alen);
    if (!v || alen < sizeof(*value))
        return false;
    lc_bytes_copy(value, v, sizeof(*value));
    return true;
}

/* ─── Interfaces ────────────────────────────────────────────────────────── */

int rtnl_open(rtnl *nl) {
    lc_result made = lc_socket_open(LC_AF_NETLINK, LC_SOCK_RAW, NETLINK_ROUTE);
    nl->fd = made.error ? -1 : (int32_t)made.value;
    nl->seq = 0;
    return made.error ? -made.error : 0;
}

void rtnl_close(rtnl *nl) {
    if (nl->fd >= 0)
        lc_kernel_close_file(nl->fd);
    nl->fd = -1;
}

/* A request about one interface: by its name, or with NULL by its index. */
static void link_request(struct rtnl_req *r, uint16_t type, uint16_t flags, const char *ifname, int index,
                         uint32_t up) {
    lc_ifinfomsg ifi = { .index = index, .flags = up, .change = up };
    req_begin(r, type, flags, &ifi, sizeof(ifi));
    if (ifname)
        req_string(r, IFLA_IFNAME, ifname);
}

struct link_found {
    int      index;
    char    *alias;
    size_t   alias_max;
    char    *name;
    size_t   name_max;
    uint8_t *mac;           /* its hardware address, of MAC_LEN bytes, when asked for */
};

static int read_link(uint16_t type, const uint8_t *payload, uint32_t len, void *ctx) {
    struct link_found *f = ctx;
    lc_ifinfomsg ifi;
    if (type != RTM_NEWLINK || len < sizeof(ifi))
        return -LC_ERR_INVAL;
    lc_bytes_copy(&ifi, payload, sizeof(ifi));
    const uint8_t *attrs = payload + align4(sizeof(ifi));
    uint32_t alen = len - align4(sizeof(ifi));
    if (f->alias && !attr_text(attrs, alen, IFLA_IFALIAS, f->alias, f->alias_max))
        f->alias[0] = '\0';
    if (f->name && !attr_text(attrs, alen, IFLA_IFNAME, f->name, f->name_max))
        return -LC_ERR_INVAL;
    if (f->mac) {
        uint32_t mlen = 0;
        const uint8_t *m = attr_find(attrs, alen, IFLA_ADDRESS, &mlen);
        if (!m || mlen != MAC_LEN)
            return -LC_ERR_INVAL;
        lc_bytes_copy(f->mac, m, MAC_LEN);
    }
    f->index = ifi.index;
    return 0;
}

int rtnl_link_get(rtnl *nl, const char *ifname, char *alias, size_t alias_max) {
    struct rtnl_req r;
    link_request(&r, RTM_GETLINK, 0, ifname, 0, 0);
    struct link_found f = { .index = 0, .alias = alias_max ? alias : NULL, .alias_max = alias_max };
    if (f.alias)
        f.alias[0] = '\0';
    int rc = rtnl_talk(nl, &r, read_link, &f);
    if (rc < 0)
        return rc;
    return f.index > 0 ? f.index : -LC_ERR_NODEV;
}

/* ip link show <ifname>: its index, and its hardware address into mac */
int rtnl_link_address(rtnl *nl, const char *ifname, uint8_t mac[MAC_LEN]) {
    struct rtnl_req r;
    link_request(&r, RTM_GETLINK, 0, ifname, 0, 0);
    struct link_found f = { .index = 0, .mac = mac };
    int rc = rtnl_talk(nl, &r, read_link, &f);
    if (rc < 0)
        return rc;
    return f.index > 0 ? f.index : -LC_ERR_NODEV;
}

/* ip link set dev <index> address <mac>. The kernel forgets the interface's
 * neighbours with it, permanent ones too, even where the address is the one
 * it had: asked for only where it is another. */
int rtnl_link_set_address(rtnl *nl, int index, const uint8_t mac[MAC_LEN]) {
    struct rtnl_req r;
    link_request(&r, RTM_NEWLINK, NLM_F_ACK, NULL, index, 0);
    req_attr(&r, IFLA_ADDRESS, mac, MAC_LEN);
    return rtnl_talk(nl, &r, NULL, NULL);
}

int rtnl_link_name(rtnl *nl, int index, char out[IFNAME_TEXT_MAX]) {
    struct rtnl_req r;
    link_request(&r, RTM_GETLINK, 0, NULL, index, 0);
    struct link_found f = { .index = 0, .name = out, .name_max = IFNAME_TEXT_MAX };
    int rc = rtnl_talk(nl, &r, read_link, &f);
    return rc < 0 ? rc : f.index > 0 ? 0 : -LC_ERR_NODEV;
}

static const uint16_t CREATE_NEW = NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;

/* ip link add <ifname> type veth peer name <peer> address <mac> netns <pid>,
 * with the peer's address lightbox's where mac is given */
int rtnl_veth_add(rtnl *nl, const char *ifname, const char *peer, int peer_pid, const uint8_t *peer_mac) {
    struct rtnl_req r;
    link_request(&r, RTM_NEWLINK, CREATE_NEW, ifname, 0, 0);
    req_nest(&r, IFLA_LINKINFO);
    req_string(&r, IFLA_INFO_KIND, "veth");
    req_nest(&r, IFLA_INFO_DATA);
    req_nest(&r, VETH_INFO_PEER);
    lc_ifinfomsg peer_ifi = { .index = 0 };    /* the peer's own header, then its attributes */
    req_raw(&r, &peer_ifi, sizeof(peer_ifi));
    req_string(&r, IFLA_IFNAME, peer);
    if (peer_mac)
        req_attr(&r, IFLA_ADDRESS, peer_mac, MAC_LEN);
    req_u32(&r, IFLA_NET_NS_PID, (uint32_t)peer_pid);
    req_nest_end(&r);
    req_nest_end(&r);
    req_nest_end(&r);
    return rtnl_talk(nl, &r, NULL, NULL);
}

/* ip link add name <ifname> address <mac> type bridge: with an address of
 * its own, which the kernel then keeps, where it would otherwise take the
 * lowest of its ports' as they come and go */
int rtnl_bridge_add(rtnl *nl, const char *ifname, const uint8_t *mac) {
    struct rtnl_req r;
    link_request(&r, RTM_NEWLINK, CREATE_NEW, ifname, 0, 0);
    if (mac)
        req_attr(&r, IFLA_ADDRESS, mac, MAC_LEN);
    req_nest(&r, IFLA_LINKINFO);
    req_string(&r, IFLA_INFO_KIND, "bridge");
    req_nest_end(&r);
    return rtnl_talk(nl, &r, NULL, NULL);
}

/* ip link set dev <ifname> alias <alias> master <index>: one request, in
 * which the kernel sets the alias before it makes the interface a port. */
int rtnl_link_attach(rtnl *nl, const char *ifname, const char *alias, int master) {
    struct rtnl_req r;
    link_request(&r, RTM_NEWLINK, NLM_F_ACK, ifname, 0, 0);
    req_text(&r, IFLA_IFALIAS, alias);
    req_u32(&r, IFLA_MASTER, (uint32_t)master);
    return rtnl_talk(nl, &r, NULL, NULL);
}

/* ip link set dev <ifname> type bridge_slave isolated on: the bridge's
 * setting of its port, which the bridge has to be the master of already */
int rtnl_port_isolate(rtnl *nl, const char *ifname) {
    struct rtnl_req r;
    link_request(&r, RTM_NEWLINK, NLM_F_ACK, ifname, 0, 0);
    req_nest(&r, IFLA_LINKINFO);
    req_string(&r, IFLA_INFO_SLAVE_KIND, "bridge");
    req_nest(&r, IFLA_INFO_SLAVE_DATA);
    req_u8(&r, IFLA_BRPORT_ISOLATED, 1);
    req_nest_end(&r);
    req_nest_end(&r);
    return rtnl_talk(nl, &r, NULL, NULL);
}

/* ─── Neighbours, and the bridge's table of addresses ──────────────────── */

/* Of <linux/rtnetlink.h>, <linux/neighbour.h> and <linux/if_link.h>, which
 * lightc does not have (ROADMAP N.4) */
#define LB_RTM_NEWNEIGH             28
#define LB_RTM_DELNEIGH             29
#define LB_RTM_GETNEIGH             30
#define LB_NDA_DST                  1       /* the neighbour's address */
#define LB_NDA_LLADDR               2       /* its hardware address */
#define LB_NUD_NOARP                0x40    /* of the bridge's table: static, never aged */
#define LB_NUD_PERMANENT            0x80    /* of a neighbour's: no ARP or NDP changes it */
#define LB_NTF_MASTER               0x04    /* the bridge's table, which the port's master keeps */
#define LB_NTF_STICKY               0x40    /* no frame that comes in by another port moves it */
#define LB_AF_BRIDGE                7
#define LB_IFLA_BRPORT_LEARNING     8       /* uint8_t: 0 learns no address from what comes in by it */
#define LB_IFLA_BRPORT_UNICAST_FLOOD 9      /* uint8_t: 0 sends it no frame to an address unknown */
#define LB_IFLA_BRPORT_LOCKED       39      /* uint8_t: 1 takes in no frame from an address not on it,
                                             * Linux 5.18; an older kernel passes it over */

typedef struct {
    uint8_t  family;
    uint8_t  pad1;
    uint16_t pad2;
    int32_t  index;
    uint16_t state;
    uint8_t  flags;
    uint8_t  type;
} lb_ndmsg;

static const uint16_t REPLACE = NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;

/*
 * The port of a box's interface, pinned to its MAC address (ROADMAP N.4):
 *   bridge fdb replace <mac> dev <ifname> master static sticky
 *   ip link set <ifname> type bridge_slave learning off flood off locked on
 * The address is the bridge's for that port, and no frame that comes in by
 * another moves it; the bridge learns nothing from what comes in by it, so
 * that what a box sends from another's address takes nothing of the other's;
 * it sends the port no frame to an address it does not know, which would
 * otherwise go out by every port; and from Linux 5.18 it takes in by it no
 * frame from another address.
 */
int rtnl_port_pin(rtnl *nl, const char *ifname, const uint8_t mac[MAC_LEN]) {
    int index = rtnl_link_get(nl, ifname, NULL, 0);
    if (index < 0)
        return index;
    struct rtnl_req r;
    lb_ndmsg nd = { .family = LB_AF_BRIDGE, .index = index, .state = LB_NUD_NOARP,
                    .flags = LB_NTF_MASTER | LB_NTF_STICKY };
    req_begin(&r, LB_RTM_NEWNEIGH, REPLACE, &nd, sizeof(nd));
    req_attr(&r, LB_NDA_LLADDR, mac, MAC_LEN);
    int rc = rtnl_talk(nl, &r, NULL, NULL);
    if (rc < 0)
        return rc;
    link_request(&r, RTM_NEWLINK, NLM_F_ACK, ifname, 0, 0);
    req_nest(&r, IFLA_LINKINFO);
    req_string(&r, IFLA_INFO_SLAVE_KIND, "bridge");
    req_nest(&r, IFLA_INFO_SLAVE_DATA);
    req_u8(&r, LB_IFLA_BRPORT_LEARNING, 0);
    req_u8(&r, LB_IFLA_BRPORT_UNICAST_FLOOD, 0);
    req_u8(&r, LB_IFLA_BRPORT_LOCKED, 1);
    req_nest_end(&r);
    req_nest_end(&r);
    return rtnl_talk(nl, &r, NULL, NULL);
}

/* ip neigh replace <addr> lladdr <mac> nud permanent dev <index>, of IPv4
 * (4 bytes) or IPv6 (16): an entry that no ARP or NDP changes */
int rtnl_neigh_pin(rtnl *nl, int index, bool six, const uint8_t *addr, const uint8_t mac[MAC_LEN]) {
    struct rtnl_req r;
    lb_ndmsg nd = { .family = six ? LC_AF_INET6 : LC_AF_INET, .index = index, .state = LB_NUD_PERMANENT };
    req_begin(&r, LB_RTM_NEWNEIGH, REPLACE, &nd, sizeof(nd));
    req_attr(&r, LB_NDA_DST, addr, six ? 16 : 4);
    req_attr(&r, LB_NDA_LLADDR, mac, MAC_LEN);
    return rtnl_talk(nl, &r, NULL, NULL);
}

#define NEIGH_FORGET_MAX 8

struct neigh_found {
    int      index;
    const uint8_t *mac;
    int      count;
    uint8_t  family[NEIGH_FORGET_MAX];
    uint8_t  addr[NEIGH_FORGET_MAX][16];
};

static int read_neigh(uint16_t type, const uint8_t *payload, uint32_t len, void *ctx) {
    struct neigh_found *f = ctx;
    lb_ndmsg nd;
    if (type != LB_RTM_NEWNEIGH || len < sizeof(nd))
        return 0;
    lc_bytes_copy(&nd, payload, sizeof(nd));
    if (nd.index != f->index || (nd.family != LC_AF_INET && nd.family != LC_AF_INET6) ||
        f->count == NEIGH_FORGET_MAX)
        return 0;
    const uint8_t *attrs = payload + align4(sizeof(nd));
    uint32_t alen = len - align4(sizeof(nd)), mlen = 0, dlen = 0;
    const uint8_t *mac = attr_find(attrs, alen, LB_NDA_LLADDR, &mlen);
    const uint8_t *dst = attr_find(attrs, alen, LB_NDA_DST, &dlen);
    if (!mac || mlen != MAC_LEN || lc_bytes_compare(mac, f->mac, MAC_LEN) != 0 || !dst ||
        dlen != (nd.family == LC_AF_INET6 ? 16u : 4u))
        return 0;
    f->family[f->count] = nd.family;
    lc_bytes_copy(f->addr[f->count], dst, dlen);
    f->count++;
    return 0;
}

/* ip neigh del, of every entry on the interface of index whose hardware
 * address is mac, of IPv4 and of IPv6: what rtnl_neigh_pin put there for a
 * box, whatever its addresses were. 0, or minus an errno. */
int rtnl_neigh_forget(rtnl *nl, int index, const uint8_t mac[MAC_LEN]) {
    struct rtnl_req r;
    lb_ndmsg all = { .family = 0 };
    req_begin(&r, LB_RTM_GETNEIGH, NLM_F_DUMP, &all, sizeof(all));
    struct neigh_found f = { .index = index, .mac = mac };
    int rc = rtnl_talk(nl, &r, read_neigh, &f);
    if (rc < 0)
        return rc;
    for (int i = 0; i < f.count; i++) {
        bool six = f.family[i] == LC_AF_INET6;
        lb_ndmsg nd = { .family = f.family[i], .index = index };
        req_begin(&r, LB_RTM_DELNEIGH, NLM_F_ACK, &nd, sizeof(nd));
        req_attr(&r, LB_NDA_DST, f.addr[i], six ? 16 : 4);
        int del = rtnl_talk(nl, &r, NULL, NULL);
        if (del < 0 && del != -LC_ERR_NOENT && rc == 0)
            rc = del;
    }
    return rc;
}

/* ip link set <ifname> up */
int rtnl_link_up(rtnl *nl, const char *ifname) {
    struct rtnl_req r;
    link_request(&r, RTM_NEWLINK, NLM_F_ACK, ifname, 0, IFF_UP);
    return rtnl_talk(nl, &r, NULL, NULL);
}

/* ip link delete <ifname>: a veth goes with its peer */
int rtnl_link_delete(rtnl *nl, const char *ifname) {
    struct rtnl_req r;
    link_request(&r, RTM_DELLINK, NLM_F_ACK, ifname, 0, 0);
    return rtnl_talk(nl, &r, NULL, NULL);
}

/* ─── Addresses and routes ──────────────────────────────────────────────── */

/* ip addr add <addr>/<prefix> dev <index> */
int rtnl_addr_add(rtnl *nl, int index, uint32_t addr, int prefix) {
    struct rtnl_req r;
    lc_ifaddrmsg ifa = {
        .family = LC_AF_INET, .prefix_length = (uint8_t)prefix, .scope = RT_SCOPE_UNIVERSE, .index = (uint32_t)index,
    };
    req_begin(&r, RTM_NEWADDR, CREATE_NEW, &ifa, sizeof(ifa));
    req_ipv4(&r, IFA_LOCAL, addr);
    req_ipv4(&r, IFA_ADDRESS, addr);
    return rtnl_talk(nl, &r, NULL, NULL);
}

/* An address of the kernel's IFA_F_NODAD: in use at once, with no
 * duplicate address detection, which lightbox's addresses need none of. */
#define LB_IFA_F_NODAD 0x02

/* ip addr add <addr>/<prefix> dev <index> nodad, of IPv6. One that is there
 * already is LC_ERR_EXIST. */
int rtnl_addr6_add(rtnl *nl, int index, const uint8_t addr[16], int prefix) {
    struct rtnl_req r;
    lc_ifaddrmsg ifa = {
        .family = LC_AF_INET6, .prefix_length = (uint8_t)prefix, .flags = LB_IFA_F_NODAD,
        .scope = RT_SCOPE_UNIVERSE, .index = (uint32_t)index,
    };
    req_begin(&r, RTM_NEWADDR, CREATE_NEW, &ifa, sizeof(ifa));
    req_attr(&r, IFA_LOCAL, addr, 16);
    req_attr(&r, IFA_ADDRESS, addr, 16);
    req_u32(&r, IFA_FLAGS, LB_IFA_F_NODAD);
    return rtnl_talk(nl, &r, NULL, NULL);
}

/* ip -6 route add default via <gateway> dev <index> */
int rtnl_default_route6_add(rtnl *nl, const uint8_t gateway[16], int index) {
    struct rtnl_req r;
    lc_rtmsg rt = {
        .family = LC_AF_INET6, .table = RT_TABLE_MAIN, .protocol = RTPROT_BOOT,
        .scope = RT_SCOPE_UNIVERSE, .type = RTN_UNICAST,
    };
    req_begin(&r, RTM_NEWROUTE, CREATE_NEW, &rt, sizeof(rt));
    req_attr(&r, RTA_GATEWAY, gateway, 16);
    req_u32(&r, RTA_OIF, (uint32_t)index);
    return rtnl_talk(nl, &r, NULL, NULL);
}

/* ip route add default via <gateway> dev <index> */
int rtnl_default_route_add(rtnl *nl, uint32_t gateway, int index) {
    struct rtnl_req r;
    lc_rtmsg rt = {
        .family = LC_AF_INET, .table = RT_TABLE_MAIN, .protocol = RTPROT_BOOT,
        .scope = RT_SCOPE_UNIVERSE, .type = RTN_UNICAST,
    };
    req_begin(&r, RTM_NEWROUTE, CREATE_NEW, &rt, sizeof(rt));
    req_ipv4(&r, RTA_GATEWAY, gateway);
    req_u32(&r, RTA_OIF, (uint32_t)index);
    return rtnl_talk(nl, &r, NULL, NULL);
}

static int read_route(uint16_t type, const uint8_t *payload, uint32_t len, void *ctx) {
    int *index = ctx;
    lc_rtmsg rt;
    if (type != RTM_NEWROUTE || len < sizeof(rt) || *index > 0)
        return 0;
    lc_bytes_copy(&rt, payload, sizeof(rt));
    const uint8_t *attrs = payload + align4(sizeof(rt));
    uint32_t alen = len - align4(sizeof(rt));
    uint32_t table = rt.table, oif = 0;
    (void)attr_u32(attrs, alen, RTA_TABLE, &table);     /* a table past 255 is named only here */
    if (rt.family == LC_AF_INET && rt.dst_length == 0 && rt.type == RTN_UNICAST && table == RT_TABLE_MAIN &&
        attr_u32(attrs, alen, RTA_OIF, &oif) && oif > 0 && oif <= 0x7fffffffu)
        *index = (int)oif;
    return 0;
}

/* ip route show default: the interface of the main table's first default
 * route that names one; 0 when none does */
int rtnl_default_route_index(rtnl *nl) {
    struct rtnl_req r;
    lc_rtmsg rt = { .family = LC_AF_INET };
    req_begin(&r, RTM_GETROUTE, NLM_F_DUMP, &rt, sizeof(rt));
    int index = 0;
    int rc = rtnl_talk(nl, &r, read_route, &index);
    return rc < 0 ? rc : index;
}

/* ─── The container's side ──────────────────────────────────────────────── */

/*
 * The neighbours a box has from its start, permanent, so that no ARP or NDP
 * of another box's changes where its packets go (ROADMAP N.4): the gateway,
 * the bridge, at its MAC address of lightbox's, and each box of its links,
 * by its address, of IPv6 too with addr6. 0, or minus an errno.
 */
static int pin_neighbours(rtnl *nl, int index, uint32_t gateway, const uint8_t *addr6, const uint8_t *gateway6,
                          const uint32_t *peers, const uint8_t (*peers6)[16], int npeers) {
    uint8_t mac[MAC_LEN], v4[4];
    for (int i = -1; i < npeers; i++) {
        uint32_t a = i < 0 ? gateway : peers[i];
        mac_of(a, mac);
        for (int b = 0; b < 4; b++)
            v4[b] = (uint8_t)(a >> (24 - 8 * b));
        int rc = rtnl_neigh_pin(nl, index, false, v4, mac);
        if (rc == 0 && addr6)
            rc = rtnl_neigh_pin(nl, index, true, i < 0 ? gateway6 : peers6[i], mac);
        if (rc < 0)
            return rc;
    }
    return 0;
}

/*
 * What init does in the container's network namespace, where the start put
 * eth0: pin its neighbours, bring it up, give it its address and route
 * through the bridge, and with addr6 its IPv6 address, a /64, and the route
 * through gateway6. No process enters the namespace from the host for it. 0,
 * or -1 once what failed has been said.
 */
int container_interface_up(uint32_t addr, int prefix, uint32_t gateway, const uint8_t *addr6, const uint8_t *gateway6,
                           const uint32_t *peers, const uint8_t (*peers6)[16], int npeers) {
    rtnl nl;
    const char *step = "cannot open a netlink socket for ";
    int rc = rtnl_open(&nl);
    if (rc == 0) {
        int index = rtnl_link_get(&nl, CONTAINER_IFNAME, NULL, 0);
        step = NULL;
        if (index < 0) {
            rc = index;
            step = "cannot find ";
        } else if ((rc = pin_neighbours(&nl, index, gateway, addr6, gateway6, peers, peers6, npeers)) < 0) {
            step = "cannot give its permanent neighbours to ";
        } else if ((rc = rtnl_link_up(&nl, CONTAINER_IFNAME)) < 0) {
            step = "cannot bring up ";
        } else if ((rc = rtnl_addr_add(&nl, index, addr, prefix)) < 0) {
            step = "cannot give its address to ";
        } else if ((rc = rtnl_default_route_add(&nl, gateway, index)) < 0) {
            step = "cannot add the default route through ";
        } else if (addr6 && (rc = rtnl_addr6_add(&nl, index, addr6, SUBNET6_PREFIX)) < 0) {
            step = "cannot give its IPv6 address to ";
        } else if (addr6 && (rc = rtnl_default_route6_add(&nl, gateway6, index)) < 0) {
            step = "cannot add the IPv6 default route through ";
        }
        rtnl_close(&nl);
    }
    if (!step)
        return 0;
    char digits[16];
    fmt_int(digits, -rc);
    print_str(STDERR, "Error: ");
    print_str(STDERR, step);
    print_str(STDERR, CONTAINER_IFNAME " in the container (errno ");
    print_str(STDERR, digits);
    print_str(STDERR, ")\n");
    return -1;
}
