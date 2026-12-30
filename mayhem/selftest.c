// Known-answer checks of ldns parsing/serialisation, printed one result per line; test.sh diffs
// the output against mayhem/selftest.expected. Built with the project's normal flags.
#include <ldns/ldns.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void rr_roundtrip(const char *name, const char *text)
{
	ldns_rr *rr = NULL;
	ldns_status st = ldns_rr_new_frm_str(&rr, text, 3600, NULL, NULL);
	if (st != LDNS_STATUS_OK) {
		printf("%s: error %s\n", name, ldns_get_errorstr_by_id(st));
		return;
	}
	char *s = ldns_rr2str(rr);
	/* strip trailing newline */
	size_t l = strlen(s);
	if (l && s[l - 1] == '\n') s[l - 1] = 0;
	printf("%s: %s\n", name, s);
	free(s);
	ldns_rr_free(rr);
}

static void rdf_roundtrip(const char *name, ldns_rdf_type t, const char *text)
{
	ldns_rdf *rdf = ldns_rdf_new_frm_str(t, text);
	if (!rdf) {
		printf("%s: rejected\n", name);
		return;
	}
	char *s = ldns_rdf2str(rdf);
	printf("%s: %s (%zu bytes)\n", name, s, ldns_rdf_size(rdf));
	free(s);
	ldns_rdf_deep_free(rdf);
}

int main(void)
{
	rr_roundtrip("a", "www.example.com. 300 IN A 192.0.2.1");
	rr_roundtrip("aaaa", "www.example.com. 300 IN AAAA 2001:db8::1");
	rr_roundtrip("mx", "example.com. 3600 IN MX 10 mail.example.com.");
	rr_roundtrip("txt", "example.com. 60 IN TXT \"hello world\"");
	rr_roundtrip("nsec", "a.example.com. 3600 IN NSEC b.example.com. A MX RRSIG NSEC");
	rr_roundtrip("nsec-types-1000", "a.example.com. 3600 IN NSEC b.example.com. TYPE1000 TYPE65280");
	rr_roundtrip("bad-a", "www.example.com. 300 IN A 999.0.0.1");
	rr_roundtrip("soa", "example.com. 3600 IN SOA ns.example.com. host.example.com. 1 7200 3600 1209600 300");

	rdf_roundtrip("rdf-a", LDNS_RDF_TYPE_A, "10.1.2.3");
	rdf_roundtrip("rdf-bad-a", LDNS_RDF_TYPE_A, "10.1.2");
	rdf_roundtrip("rdf-int16", LDNS_RDF_TYPE_INT16, "65535");
	rdf_roundtrip("rdf-time", LDNS_RDF_TYPE_TIME, "20200101000000");

	/* wire round trip of a query with a fixed id */
	ldns_pkt *q = NULL;
	if (ldns_pkt_query_new_frm_str(&q, "example.com.", LDNS_RR_TYPE_MX, LDNS_RR_CLASS_IN, LDNS_RD) == LDNS_STATUS_OK) {
		ldns_pkt_set_id(q, 0x1234);
		uint8_t *w = NULL;
		size_t wl = 0;
		if (ldns_pkt2wire(&w, q, &wl) == LDNS_STATUS_OK) {
			printf("query-wire(%zu):", wl);
			for (size_t i = 0; i < wl; i++) printf(" %02x", w[i]);
			printf("\n");
			ldns_pkt *p = NULL;
			if (ldns_wire2pkt(&p, w, wl) == LDNS_STATUS_OK) {
				printf("parsed: id=%u rd=%d qd=%u qtype=%d\n", ldns_pkt_id(p), ldns_pkt_rd(p),
				       ldns_pkt_qdcount(p),
				       (int)ldns_rr_get_type(ldns_rr_list_rr(ldns_pkt_question(p), 0)));
				ldns_pkt_free(p);
			} else printf("parsed: error\n");
			free(w);
		}
		ldns_pkt_free(q);
	}
	/* a response with one A answer, name compressed */
	static const uint8_t resp[] = {
		0xab,0xcd, 0x81,0x80, 0,1, 0,1, 0,0, 0,0,
		3,'w','w','w',7,'e','x','a','m','p','l','e',3,'c','o','m',0, 0,1, 0,1,
		0xc0,0x0c, 0,1, 0,1, 0,0,0x0e,0x10, 0,4, 192,0,2,7 };
	ldns_pkt *rp = NULL;
	if (ldns_wire2pkt(&rp, resp, sizeof(resp)) == LDNS_STATUS_OK) {
		char *s = ldns_rr2str(ldns_rr_list_rr(ldns_pkt_answer(rp), 0));
		printf("answer: %s", s);
		free(s);
		ldns_pkt_free(rp);
	} else printf("answer: error\n");
	ldns_pkt *bad = NULL;
	printf("truncated: %s\n", ldns_wire2pkt(&bad, resp, 20) == LDNS_STATUS_OK ? "accepted" : "rejected");
	if (bad) ldns_pkt_free(bad);

	/* zone parsing */
	const char *zt = "$ORIGIN example.org.\n$TTL 600\n@ IN SOA ns host 1 2 3 4 5\n@ IN NS ns\nns IN A 10.0.0.1\nwww IN CNAME ns\n";
	FILE *fp = fmemopen((void *)zt, strlen(zt), "r");
	ldns_zone *z = NULL;
	if (fp && ldns_zone_new_frm_fp(&z, fp, NULL, 3600, LDNS_RR_CLASS_IN) == LDNS_STATUS_OK) {
		printf("zone: %zu rrs, soa=%s\n", ldns_rr_list_rr_count(ldns_zone_rrs(z)) + 1,
		       ldns_rr_get_type(ldns_zone_soa(z)) == LDNS_RR_TYPE_SOA ? "yes" : "no");
		ldns_zone_deep_free(z);
	} else printf("zone: error\n");
	if (fp) fclose(fp);

	/* durations and periods */
	ldns_duration_type *d = ldns_duration_create_from_string("P1Y2M3DT4H5M6S");
	if (d) { char *s = ldns_duration2string(d); printf("duration: %s\n", s); free(s); ldns_duration_cleanup(d); }
	else printf("duration: error\n");
	const char *pe = NULL;
	unsigned per = (unsigned)ldns_str2period("1h30m", &pe);
	printf("period: %u\n", per);
	return 0;
}
