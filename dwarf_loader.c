/*
  SPDX-License-Identifier: GPL-2.0-only

  Copyright (C) 2008 Arnaldo Carvalho de Melo <acme@redhat.com>
*/

#include <assert.h>
#include <dirent.h>
#include <dwarf.h>
#include <elfutils/libdwfl.h>
#include <elfutils/version.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <libelf.h>
#include <limits.h>
#include <pthread.h>
#include <search.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "config.h"
#include "list.h"
#include "dwarves.h"
#include "dutil.h"
#include "hash.h"

#ifndef DW_AT_alignment
#define DW_AT_alignment 0x88
#endif

#ifndef DW_AT_GNU_vector
#define DW_AT_GNU_vector 0x2107
#endif

#ifndef DW_TAG_GNU_call_site
#define DW_TAG_GNU_call_site 0x4109
#define DW_TAG_GNU_call_site_parameter 0x410a
#endif

#ifndef DW_TAG_call_site
#define DW_TAG_call_site 0x48
#define DW_TAG_call_site_parameter 0x49
#endif

#ifndef DW_FORM_implicit_const
#define DW_FORM_implicit_const 0x21
#endif

#ifndef DW_OP_addrx
#define DW_OP_addrx 0xa1
#endif

#ifndef EM_RISCV
#define EM_RISCV	243
#endif

/*
 * libdw internal caches (tsearch trees for locations, decl file/line, etc.)
 * are not thread-safe unless elfutils was compiled with --enable-thread-safety.
 * When that option is active, elfutils >= 0.194 uses eu_tsearch with proper
 * locking and >= 0.194 also replaces the abbrev rwlock with __atomic builtins,
 * eliminating the overhead that rwlock_tryrdlock imposed even in serial mode.
 *
 * _ELFUTILS_THREAD_SAFE is defined in <elfutils/version.h> when the library
 * was built thread-safe.  When present we skip our own mutex; when absent we
 * serialize the racy calls ourselves.
 */
#ifdef _ELFUTILS_THREAD_SAFE
static inline void libdw__lock_lock(void)   { }
static inline void libdw__lock_unlock(void) { }
#else
static pthread_mutex_t libdw__lock = PTHREAD_MUTEX_INITIALIZER;
static inline void libdw__lock_lock(void)   { pthread_mutex_lock(&libdw__lock); }
static inline void libdw__lock_unlock(void) { pthread_mutex_unlock(&libdw__lock); }
#endif

static uint32_t hashtags__bits = 12;
static uint32_t max_hashtags__bits = 21;

static uint32_t hashtags__fn(Dwarf_Off key)
{
	return hash_64(key, hashtags__bits);
}

bool no_bitfield_type_recode = true;

static void __tag__print_not_supported(uint32_t tag, const char *func, unsigned long long offset)
{
	static bool dwarf_tags_warned[DW_TAG_GNU_call_site_parameter + 64];

	if (tag < sizeof(dwarf_tags_warned)) {
		if (dwarf_tags_warned[tag])
			return;
		dwarf_tags_warned[tag] = true;
	}

	fprintf(stderr, "%s: tag not supported %#x (%s) at <%llx>!\n", func,
		tag, dwarf_tag_name(tag), offset);
}

#define tag__print_not_supported(die) \
	__tag__print_not_supported(dwarf_tag(die), __func__, dwarf_dieoffset(die))

static void __cu__tag_not_handled(const struct cu *cu, Dwarf_Die *die, const char *fn)
{
	uint32_t tag = dwarf_tag(die);

	fprintf(stderr, "%s: DW_TAG_%s (%#x) @ <%#llx> not handled in a %s CU!\n",
		fn, dwarf_tag_name(tag), tag,
		(unsigned long long)dwarf_dieoffset(die), lang__int2str(cu->language));
}

static struct tag unsupported_tag;

#define cu__tag_not_handled(cu, die) __cu__tag_not_handled(cu, die, __FUNCTION__)

/*
 * Each DWARF reference attribute can point to one of three offset spaces:
 *  1. Main file — the default, looked up in dcu->hash_*
 *  2. .debug_types — DW_FORM_ref_sig8, looked up in dcu->type_unit->hash_*
 *  3. dwz alt file — DW_FORM_GNU_ref_alt, looked up in dcu->alt->hash_*
 *
 * The from_types_section and from_alt bitfields record which space each
 * reference attribute targets, so the lookup functions go directly to the
 * right hash table without fallback searches.
 */
struct dwarf_tag {
	struct hlist_node hash_node;
	Dwarf_Off	 type;
	Dwarf_Off	 id;
	union {
		Dwarf_Off abstract_origin;
		Dwarf_Off containing_type;
	};
	Dwarf_Off	 specification;
	struct {
		bool		 type:1;
		bool		 abstract_origin:1;
		bool		 containing_type:1;
		bool		 specification:1;
	} from_types_section;
	struct {
		bool		 type:1;
		bool		 abstract_origin:1;
		bool		 containing_type:1;
		bool		 specification:1;
	} from_alt;
	uint16_t         decl_line;
	uint32_t         small_id;
	const char	 *decl_file;
};

static inline struct tag *dtag__tag(struct dwarf_tag *dtag)
{
	return (struct tag *)(dtag + 1);
}

static inline struct dwarf_tag *tag__dwarf(const struct tag *tag)
{
	return ((struct dwarf_tag *)tag) - 1;
}

struct alt_pu {
	Dwarf_Off start;	/* first DIE offset in this PU */
	Dwarf_Off end;		/* first offset past this PU (next CU header) */
	bool	  hit;		/* referenced by main CUs? */
};

struct excluded_cu {
	Dwarf_Off start;
	Dwarf_Off end;
};

struct dwarf_cu {
	struct hlist_head *hash_tags;	/* tags (functions, etc.) keyed by DWARF offset */
	struct hlist_head *hash_types;	/* types keyed by DWARF offset */
	struct dwarf_tag *last_type_lookup;
	struct cu *cu;
	struct dwarf_cu *type_unit;	/* .debug_types offset space */
	struct dwarf_cu *alt;		/* dwz alt file offset space */
	Dwarf_Off *imported_units;	/* dedup: visited same-file partial unit offsets */
	uint32_t  nr_imported_units;
	uint32_t  allocated_imported_units;
	struct alt_pu *alt_pus;
	uint32_t  nr_alt_pus;
	uint32_t  allocated_alt_pus;
	bool	  processing_alt;	/* true while processing alt-file DIEs */
	struct excluded_cu *excluded_cus;	/* skipped by early_cu_filter when merging */
	uint32_t  nr_excluded_cus;
	Dwarf	  *dw;
	struct conf_load *conf;
};

static int dwarf_cu__init(struct dwarf_cu *dcu, struct cu *cu)
{
	static struct dwarf_tag sentinel_dtag = { .id = ULLONG_MAX, };
	uint64_t hashtags_size = 1UL << hashtags__bits;

	dcu->cu = cu;

	dcu->hash_tags = cu__malloc(cu, sizeof(struct hlist_head) * hashtags_size);
	if (!dcu->hash_tags)
		return -ENOMEM;

	dcu->hash_types = cu__malloc(cu, sizeof(struct hlist_head) * hashtags_size);
	if (!dcu->hash_types) {
		cu__free(cu, dcu->hash_tags);
		return -ENOMEM;
	}

	unsigned int i;
	for (i = 0; i < hashtags_size; ++i) {
		INIT_HLIST_HEAD(&dcu->hash_tags[i]);
		INIT_HLIST_HEAD(&dcu->hash_types[i]);
	}
	dcu->type_unit = NULL;
	dcu->alt = NULL;
	dcu->imported_units = NULL;
	dcu->nr_imported_units = 0;
	dcu->allocated_imported_units = 0;
	dcu->alt_pus = NULL;
	dcu->nr_alt_pus = 0;
	dcu->allocated_alt_pus = 0;
	dcu->excluded_cus = NULL;
	dcu->nr_excluded_cus = 0;
	/*
	 * processing_alt is per-merged-CU state, not thread-safe.
	 * The merged-CU path (cus__merge_and_process_cu) is
	 * single-threaded; do not parallelize merged loading
	 * without addressing this and the alt hash routing in
	 * cu__hash().
	 */
	dcu->processing_alt = false;
	// To avoid a per-lookup check against NULL in dwarf_cu__find_type_by_ref()
	dcu->last_type_lookup = &sentinel_dtag;
	return 0;
}

static struct dwarf_cu *dwarf_cu__new(struct cu *cu)
{
	struct dwarf_cu *dwarf_cu = cu__zalloc(cu, sizeof(*dwarf_cu));

	if (dwarf_cu != NULL && dwarf_cu__init(dwarf_cu, cu) != 0) {
		cu__free(cu, dwarf_cu);
		dwarf_cu = NULL;
	}

	return dwarf_cu;
}

static void dwarf_cu__delete(struct cu *cu)
{
	if (cu == NULL || cu->priv == NULL)
		return;

	struct dwarf_cu *dcu = cu->priv;

	zfree(&dcu->imported_units);
	zfree(&dcu->alt_pus);
	zfree(&dcu->excluded_cus);
	if (dcu->alt) {
		cu__free(cu, dcu->alt->hash_tags);
		cu__free(cu, dcu->alt->hash_types);
		cu__free(cu, dcu->alt);
		dcu->alt = NULL;
	}
	cu__free(cu, dcu->hash_tags);
	cu__free(cu, dcu->hash_types);
	cu__free(cu, dcu);
	cu->priv = NULL;
}

static void __tag__print_type_not_found(struct tag *tag, const char *func)
{
	struct dwarf_tag *dtag = tag__dwarf(tag);
	fprintf(stderr, "%s: couldn't find %#llx type for %#llx (%s)!\n", func,
		(unsigned long long)dtag->type, (unsigned long long)dtag->id,
		dwarf_tag_name(tag->tag));
}

#define tag__print_type_not_found(tag) \
	__tag__print_type_not_found(tag, __func__)

static void hashtags__hash(struct hlist_head *hashtable,
			   struct dwarf_tag *dtag)
{
	struct hlist_head *head = hashtable + hashtags__fn(dtag->id);
	hlist_add_head(&dtag->hash_node, head);
}

static struct dwarf_tag *hashtags__find(const struct hlist_head *hashtable,
					const Dwarf_Off id)
{
	if (id == 0)
		return NULL;

	struct dwarf_tag *tpos;
	struct hlist_node *pos;
	uint32_t bucket = hashtags__fn(id);
	const struct hlist_head *head = hashtable + bucket;

	hlist_for_each_entry(tpos, pos, head, hash_node) {
		if (tpos->id == id)
			return tpos;
	}

	return NULL;
}

/*
 * cu__hash - insert a tag into the appropriate hash table
 *
 * Three hash table sets exist per merged CU:
 *  - dcu->hash_types / hash_tags:  main-file DWARF offsets
 *  - dcu->alt->hash_types / hash_tags:  dwz alt-file offsets
 *  - dcu->type_unit->hash_types:  .debug_types offsets
 *
 * When dcu->processing_alt is set (i.e. we are processing children of
 * an alt-file partial unit), tags are hashed into dcu->alt so that
 * their alt-file offsets don't collide with main-file offsets.
 */
static void cu__hash(struct cu *cu, struct tag *tag)
{
	struct dwarf_cu *dcu = cu->priv;
	struct dwarf_cu *target = (dcu->processing_alt && dcu->alt) ? dcu->alt : dcu;
	struct hlist_head *hashtable = tag__is_tag_type(tag) ?
							target->hash_types :
							target->hash_tags;
	hashtags__hash(hashtable, tag__dwarf(tag));
}

/* Binary search for the alt PU whose [start, end) range contains offset.
 * The array is sorted by .start (built monotonically by dwarf_nextcu)
 * with non-overlapping ranges. Returns NULL if offset is not in any PU. */
static struct alt_pu *dwarf_cu__find_alt_pu(struct dwarf_cu *dcu, Dwarf_Off offset)
{
	uint32_t lo = 0, hi = dcu->nr_alt_pus;

	while (lo < hi) {
		uint32_t mid = lo + (hi - lo) / 2;

		if (offset < dcu->alt_pus[mid].start)
			hi = mid;
		else if (offset >= dcu->alt_pus[mid].end)
			lo = mid + 1;
		else
			return &dcu->alt_pus[mid];
	}
	return NULL;
}

static bool dwarf_cu__alt_pu_is_hit(struct dwarf_cu *dcu, Dwarf_Off offset)
{
	struct alt_pu *pu = dwarf_cu__find_alt_pu(dcu, offset);
	return pu ? pu->hit : false;
}

/* True when offset falls inside an alt PU that was not marked as hit —
 * i.e. it was pruned by dwarf_cu__prune_unreferenced_alt_pus(). */
static bool dwarf_cu__offset_in_pruned_alt_pu(struct dwarf_cu *dcu, Dwarf_Off offset)
{
	struct alt_pu *pu = dwarf_cu__find_alt_pu(dcu, offset);
	return pu ? !pu->hit : false;
}

/* After a from_alt lookup miss during recode, check whether the target
 * offset falls in a PU that was pruned.  This catches dwz invariant
 * violations where an inter-PU dependency was not expressed via
 * DW_TAG_imported_unit.
 *
 * Works for plain-form refs (ref4 etc.) within the alt file too:
 * dwarf_tag__set_attr_type ORs processing_alt into from_alt, so
 * intra-alt refs carry the bit even though their DWARF form is not
 * DW_FORM_GNU_ref_alt. */
static void tag__check_pruned_alt_ref(struct dwarf_cu *dcu, Dwarf_Off ref,
				      bool from_alt)
{
	if (!from_alt || dcu == NULL || dcu->nr_alt_pus == 0)
		return;
	if (dwarf_cu__offset_in_pruned_alt_pu(dcu, ref))
		fprintf(stderr,
			"         reference %#llx is in a pruned dwz alternate partial unit — "
			"possible dwz invariant violation\n"
			"         (inter-PU dependency not expressed via DW_TAG_imported_unit)\n",
			(unsigned long long)ref);
}

/*
 * Remove types/functions from dwz alternate partial units that were
 * never marked as hit.  A PU is marked hit when:
 *
 *  (a) a main-file CU references it via DW_FORM_GNU_ref_alt
 *      (attribute ref or DW_TAG_imported_unit), or
 *  (b) any other alt PU imports it via DW_TAG_imported_unit —
 *      regardless of whether that importing PU is itself reachable
 *      from a main CU, since the pre-processing pass in
 *      cus__merge_and_process_cu() walks ALL alt PUs with
 *      hit-marking enabled.
 *
 * (b) makes this a conservative over-approximation of "transitively
 * reachable from main CUs": clusters of PUs that only import each
 * other survive pruning even if no main CU references the cluster.
 * Correctness is unaffected — only the amount pruned.  Tightening
 * this to true main-rooted reachability would require recording
 * PU→PU import edges during pre-processing and propagating hits
 * from main-referenced roots before pruning.
 *
 * Safety invariant (why pruning can't remove something needed):
 * dwz expresses inter-PU dependencies via DW_TAG_imported_unit,
 * not bare DW_FORM_ref_addr.  If dwz violated this, the target PU
 * could be pruned while still referenced; tag__check_pruned_alt_ref()
 * detects that at recode time and prints a diagnostic.
 */
static void dwarf_cu__prune_unreferenced_alt_pus(struct dwarf_cu *dcu)
{
	struct dwarf_cu *alt = dcu->alt;
	struct cu *cu = dcu->cu;

	if (alt == NULL || dcu->nr_alt_pus == 0)
		return;

	uint64_t hashtags_size = 1UL << hashtags__bits;

	for (uint64_t i = 0; i < hashtags_size; i++) {
		struct dwarf_tag *dtag;
		struct hlist_node *pos, *tmp;

		hlist_for_each_entry_safe(dtag, pos, tmp, &alt->hash_types[i], hash_node) {
			if (!dwarf_cu__alt_pu_is_hit(dcu, dtag->id)) {
				struct tag *tag = dtag__tag(dtag);
				hlist_del(&dtag->hash_node);
				list_del_init(&tag->node);
				cu->types_table.entries[dtag->small_id] = NULL;
			}
		}
		hlist_for_each_entry_safe(dtag, pos, tmp, &alt->hash_tags[i], hash_node) {
			if (!dwarf_cu__alt_pu_is_hit(dcu, dtag->id)) {
				struct tag *tag = dtag__tag(dtag);
				hlist_del(&dtag->hash_node);
				list_del_init(&tag->node);
				if (tag__is_function(tag)) {
					rb_erase(&tag__function(tag)->rb_node, &cu->functions);
					cu->functions_table.entries[dtag->small_id] = NULL;
				} else
					cu->tags_table.entries[dtag->small_id] = NULL;
			}
		}
		/*
		 * Don't free pruned tags here: child tags (members) have
		 * list nodes linked through their parent's namespace.tags,
		 * so freeing parents in hash_types before processing children
		 * in hash_tags would cause use-after-free on list_del_init().
		 * All tag memory is freed when the CU is destroyed.
		 */
	}
}

/*
 * Lookup a tag (function, lexblock, etc.) by DWARF offset.
 *
 * The from_alt bit tells us the reference came from DW_FORM_GNU_ref_alt
 * or was inside an alt partial unit (processing_alt), so we go directly
 * to dcu->alt->hash_tags.  This is a direct lookup, not a fallback —
 * the DWARF form tells us which offset space the reference belongs to.
 */
static struct dwarf_tag *__dwarf_cu__find_tag_by_ref(const struct dwarf_cu *cu,
						     const Dwarf_Off ref,
						     bool from_types, bool from_alt)
{
	if (cu == NULL)
		return NULL;
	if (from_types)
		return NULL;
	if (from_alt) {
		cu = cu->alt;
		if (cu == NULL)
			return NULL;
	}
	return hashtags__find(cu->hash_tags, ref);
}

#define dwarf_cu__find_tag_by_ref(cu, dtag, field) \
	__dwarf_cu__find_tag_by_ref(cu, dtag->field, \
				    dtag->from_types_section.field, \
				    dtag->from_alt.field)

static struct dwarf_tag *dwarf_cu__load_excluded_type(struct dwarf_cu *dcu, Dwarf_Off ref);

/* Same as __dwarf_cu__find_tag_by_ref but for type lookups (hash_types). */
static struct dwarf_tag *__dwarf_cu__find_type_by_ref(struct dwarf_cu *dcu,
						      const Dwarf_Off ref,
						      bool from_types, bool from_alt)
{
	if (dcu == NULL)
		return NULL;
	if (from_types) {
		dcu = dcu->type_unit;
		if (dcu == NULL)
			return NULL;
	} else if (from_alt) {
		dcu = dcu->alt;
		if (dcu == NULL)
			return NULL;
	}

	if (dcu->last_type_lookup->id == ref)
		return dcu->last_type_lookup;

	struct dwarf_tag *dtag = hashtags__find(dcu->hash_types, ref);

	if (dtag == NULL)
		dtag = dwarf_cu__load_excluded_type(dcu, ref);
	if (dtag)
		dcu->last_type_lookup = dtag;

	return dtag;
}

#define dwarf_cu__find_type_by_ref(dcu, dtag, field) \
	__dwarf_cu__find_type_by_ref(dcu, dtag->field, \
				     dtag->from_types_section.field, \
				     dtag->from_alt.field)

static void *memdup(const void *src, size_t len, struct cu *cu)
{
	void *s = cu__malloc(cu, len);
	if (s != NULL)
		memcpy(s, src, len);
	return s;
}

/* Number decoding macros.  See 7.6 Variable Length Data.  */

#define get_uleb128_step(var, addr, nth, break)			\
	__b = *(addr)++;					\
	var |= (uintmax_t) (__b & 0x7f) << (nth * 7);		\
	if ((__b & 0x80) == 0)					\
		break

#define get_uleb128_rest_return(var, i, addrp)			\
	do {							\
		for (; i < 10; ++i) {				\
			get_uleb128_step(var, *addrp, i,	\
					  return var);		\
	}							\
	/* Other implementations set VALUE to UINT_MAX in this	\
	  case. So we better do this as well.  */		\
	return UINT64_MAX;					\
  } while (0)

static uint64_t __libdw_get_uleb128(uint64_t acc, uint32_t i,
				    const uint8_t **addrp)
{
	uint8_t __b;
	get_uleb128_rest_return (acc, i, addrp);
}

#define get_uleb128(var, addr)					\
	do {							\
		uint8_t __b;				\
		var = 0;					\
		get_uleb128_step(var, addr, 0, break);		\
		var = __libdw_get_uleb128 (var, 1, &(addr));	\
	} while (0)

static uint64_t attr_numeric(Dwarf_Die *die, uint32_t name)
{
	Dwarf_Attribute attr;
	uint32_t form;

	if (dwarf_attr(die, name, &attr) == NULL)
		return 0;

	form = dwarf_whatform(&attr);

	switch (form) {
	case DW_FORM_addr: {
		Dwarf_Addr addr;
		if (dwarf_formaddr(&attr, &addr) == 0)
			return addr;
	}
		break;
	case DW_FORM_implicit_const:
	case DW_FORM_data1:
	case DW_FORM_data2:
	case DW_FORM_data4:
	case DW_FORM_data8:
	case DW_FORM_sdata:
	case DW_FORM_udata: {
		Dwarf_Word value;
		if (dwarf_formudata(&attr, &value) == 0)
			return value;
	}
		break;
	case DW_FORM_flag:
	case DW_FORM_flag_present: {
		bool value;
		if (dwarf_formflag(&attr, &value) == 0)
			return value;
	}
		break;
	default:
		fprintf(stderr, "DW_AT_<0x%x>=0x%x\n", name, form);
		break;
	}

	return 0;
}

static uint64_t attr_alignment(Dwarf_Die *die, struct conf_load *conf)
{
	return conf->ignore_alignment_attr ? 0 : attr_numeric(die, DW_AT_alignment);
}

static uint64_t dwarf_expr(const uint8_t *expr, uint32_t len __maybe_unused)
{
	/* Common case: offset from start of the class */
	if (expr[0] == DW_OP_plus_uconst ||
	    expr[0] == DW_OP_constu) {
		uint64_t result;
		++expr;
		get_uleb128(result, expr);
		return result;
	}

	fprintf(stderr, "%s: unhandled %#x DW_OP_ operation\n",
		__func__, *expr);
	return UINT64_MAX;
}

static Dwarf_Off __attr_offset(Dwarf_Attribute *attr)
{
	Dwarf_Block block;

	switch (dwarf_whatform(attr)) {
	case DW_FORM_implicit_const:
	case DW_FORM_data1:
	case DW_FORM_data2:
	case DW_FORM_data4:
	case DW_FORM_data8:
	case DW_FORM_sdata:
	case DW_FORM_udata: {
		Dwarf_Word value;
		if (dwarf_formudata(attr, &value) == 0)
			return value;
		break;
	}
	default:
		if (dwarf_formblock(attr, &block) == 0)
			return dwarf_expr(block.data, block.length);
	}

	return 0;
}

static Dwarf_Off attr_offset(Dwarf_Die *die, const uint32_t name)
{
	Dwarf_Attribute attr;

	if (dwarf_attr(die, name, &attr) == NULL)
		return 0;

	return __attr_offset(&attr);
}

static const char *attr_string(Dwarf_Die *die, uint32_t name, struct conf_load *conf __maybe_unused)
{
	const char *str = NULL;
	Dwarf_Attribute attr;

	if (dwarf_attr(die, name, &attr) != NULL) {
		str = dwarf_formstring(&attr);

		if (conf && conf->kabi_prefix && str && strncmp(str, conf->kabi_prefix, conf->kabi_prefix_len) == 0)
			return conf->kabi_prefix;
	}

	return str;
}

/**
 * attr_type - extract a type reference attribute from a DWARF DIE
 * @die: the DWARF DIE to read the attribute from
 * @attr_name: the attribute to read (DW_AT_type, DW_AT_import, etc)
 * @offset: output DWARF offset of the referenced DIE
 * @is_alt: output flag, set when the reference points to a dwz alt file
 *
 * Resolves a DWARF reference attribute to a DIE offset.  Handles three
 * reference forms:
 *
 *  - DW_FORM_GNU_ref_alt: reference into a dwz alternate debug file.
 *    Resolved transparently by elfutils via dwarf_getalt().  Sets
 *    @is_alt so callers use the alt hash tables for lookup.
 *
 *  - DW_FORM_ref_sig8: reference into a .debug_types section (DWARF4).
 *    Returns true so callers use the type_unit hash tables.
 *
 *  - All other ref forms (ref1/ref2/ref4/ref8/ref_addr): same-file
 *    references resolved by dwarf_formref_die().
 *
 * Return: true if the reference is from the types section (DW_FORM_ref_sig8),
 *         false otherwise.  @offset and @is_alt are set on output.
 */
static bool attr_type(Dwarf_Die *die, uint32_t attr_name, Dwarf_Off *offset,
		      bool *is_alt)
{
	Dwarf_Attribute attr;

	*is_alt = false;

	if (dwarf_attr(die, attr_name, &attr) != NULL) {
		Dwarf_Die type_die;
		if (attr.form == DW_FORM_GNU_ref_alt) {
			if (dwarf_formref_die(&attr, &type_die) != NULL) {
				*offset = dwarf_dieoffset(&type_die);
				*is_alt = true;
				return false;
			}
			/* elfutils couldn't resolve the alt reference:
			 * the .gnu_debugaltlink target is missing or
			 * has a build-id mismatch.  cus__load_module()
			 * already warned once for this file after
			 * detecting DW_FORM_GNU_ref_alt in the abbrevs,
			 * so stay silent here — this fires once per
			 * reference.  Report the reference as
			 * unresolvable (offset 0). */
			*offset = 0;
			return false;
		}
		if (dwarf_formref_die(&attr, &type_die) != NULL) {
			*offset = dwarf_dieoffset(&type_die);
			return attr.form == DW_FORM_ref_sig8;
		}
	}
	*offset = 0;
	return false;
}

static int attr_location(Dwarf_Die *die, Dwarf_Op **expr, size_t *exprlen)
{
	Dwarf_Attribute attr;
	int ret = 1;

	if (dwarf_attr(die, DW_AT_location, &attr) != NULL) {
		libdw__lock_lock();
		if (dwarf_getlocation(&attr, expr, exprlen) == 0) {
			/* DW_OP_addrx needs additional lookup for real addr. */
			if (*exprlen != 0 && expr[0]->atom == DW_OP_addrx) {
				Dwarf_Attribute addr_attr;
				dwarf_getlocation_attr(&attr, expr[0], &addr_attr);

				Dwarf_Addr address;
				dwarf_formaddr (&addr_attr, &address);

				expr[0]->number = address;
			}
			ret = 0;
		}
		libdw__lock_unlock();
	}

	return ret;
}

/* The struct dwarf_tag has a fixed size while the 'struct tag' is just the base
 * class for all DWARF DW_TAG_ tags, so we must have the fixed part first
 * to be able to derive it from the one that has multiple sizes.
 */
static void *tag__alloc(struct cu *cu, size_t size)
{
	struct dwarf_tag *dtag = cu__zalloc(cu, sizeof(*dtag) + size);

	return dtag ? dtag__tag(dtag) : NULL;
}

static void tag__free(struct tag *tag, struct cu *cu)
{
	struct dwarf_tag *dtag = tag__dwarf(tag);

	cu__free(cu, dtag);
}

static void dwarf_cu__mark_alt_pu_hit(struct dwarf_cu *dcu, Dwarf_Off offset)
{
	struct alt_pu *pu = dwarf_cu__find_alt_pu(dcu, offset);
	if (pu)
		pu->hit = true;
}

/*
 * Extract a reference attribute and record which offset space it targets.
 *
 * from_alt is set when either:
 *  (a) attr_type() saw DW_FORM_GNU_ref_alt — an explicit alt reference, OR
 *  (b) we are inside an alt partial unit (processing_alt) — a same-file
 *      ref form like DW_FORM_ref4 that still refers to the alt offset space.
 *
 * This bit drives the lookup functions to search dcu->alt hash tables.
 */
enum dwarf_tag__ref_type {
	DWARF_TAG__REF_TYPE,
	DWARF_TAG__REF_ABSTRACT_ORIGIN,
	DWARF_TAG__REF_CONTAINING_TYPE,
	DWARF_TAG__REF_SPECIFICATION,
};

static void dwarf_tag__set_attr_type(struct dwarf_tag *dtag,
				     enum dwarf_tag__ref_type ref_type,
				     Dwarf_Die *die, uint32_t attr_name,
				     struct cu *cu)
{
	bool is_alt;
	Dwarf_Off offset;
	struct dwarf_cu *dcu = cu->priv;

	bool from_types = attr_type(die, attr_name, &offset, &is_alt);
	bool from_alt = is_alt || (dcu && dcu->processing_alt);

	switch (ref_type) {
	case DWARF_TAG__REF_TYPE:
		dtag->type = offset;
		dtag->from_types_section.type = from_types;
		dtag->from_alt.type = from_alt;
		break;
	case DWARF_TAG__REF_ABSTRACT_ORIGIN:
		dtag->abstract_origin = offset;
		dtag->from_types_section.abstract_origin = from_types;
		dtag->from_alt.abstract_origin = from_alt;
		break;
	case DWARF_TAG__REF_CONTAINING_TYPE:
		dtag->containing_type = offset;
		dtag->from_types_section.containing_type = from_types;
		dtag->from_alt.containing_type = from_alt;
		break;
	case DWARF_TAG__REF_SPECIFICATION:
		dtag->specification = offset;
		dtag->from_types_section.specification = from_types;
		dtag->from_alt.specification = from_alt;
		break;
	}

	/* Only mark alt PU as hit for actual cross-file refs
	 * (DW_FORM_GNU_ref_alt).  During processing_alt,
	 * internal refs within alt PUs use same-file forms
	 * (ref4 etc.) and must NOT mark PUs as hit — doing
	 * so would mark every PU via its own internal refs
	 * and defeat pruning entirely.  Transitive deps are
	 * handled by DW_TAG_imported_unit chains: if PU A
	 * imports PU B, then B gets marked hit during the
	 * alt pre-processing pass in cus__merge_and_process_cu().
	 */
	if (dcu && is_alt)
		dwarf_cu__mark_alt_pu_hit(dcu, offset);
}

static void tag__init(struct tag *tag, struct cu *cu, Dwarf_Die *die)
{
	struct dwarf_tag *dtag = tag__dwarf(tag);

	tag->tag = dwarf_tag(die);

	dtag->id  = dwarf_dieoffset(die);

	if (tag->tag == DW_TAG_imported_module || tag->tag == DW_TAG_imported_declaration)
		dwarf_tag__set_attr_type(dtag, DWARF_TAG__REF_TYPE, die, DW_AT_import, cu);
	else if (tag->tag == DW_TAG_variant_part)
		dwarf_tag__set_attr_type(dtag, DWARF_TAG__REF_TYPE, die, DW_AT_discr, cu);
	else
		dwarf_tag__set_attr_type(dtag, DWARF_TAG__REF_TYPE, die, DW_AT_type, cu);

	dwarf_tag__set_attr_type(dtag, DWARF_TAG__REF_ABSTRACT_ORIGIN, die, DW_AT_abstract_origin, cu);
	tag->recursivity_level = 0;
	tag->attributes = NULL;

	if (cu->extra_dbg_info) {
		libdw__lock_lock();

		int32_t decl_line;
		const char *decl_file = dwarf_decl_file(die);
		/*
		 * Per-thread string dedup cache: avoids strdup() when
		 * consecutive DIEs share the same decl_file pointer.
		 * Must be __thread, not plain static, because multiple
		 * worker threads call tag__init() concurrently and a
		 * shared cache would race regardless of libdw locking.
		 */
		static __thread const char *last_decl_file, *last_decl_file_ptr;

		if (decl_file != last_decl_file_ptr) {
			last_decl_file = decl_file ? strdup(decl_file) : NULL;
			last_decl_file_ptr = decl_file;
		}

		dtag->decl_file = last_decl_file;
		dwarf_decl_line(die, &decl_line);
		dtag->decl_line = decl_line;

		libdw__lock_unlock();
	}

	INIT_LIST_HEAD(&tag->node);
}

static struct tag *tag__new(Dwarf_Die *die, struct cu *cu)
{
	struct tag *tag = tag__alloc(cu, sizeof(*tag));

	if (tag != NULL)
		tag__init(tag, cu, die);

	return tag;
}

static void tag__set_spec(struct tag *tag, Dwarf_Die *die, struct cu *cu)
{
	struct dwarf_tag *dtag = tag__dwarf(tag);
	dwarf_tag__set_attr_type(dtag, DWARF_TAG__REF_SPECIFICATION, die, DW_AT_specification, cu);
}

static struct ptr_to_member_type *ptr_to_member_type__new(Dwarf_Die *die,
							  struct cu *cu)
{
	struct ptr_to_member_type *ptr = tag__alloc(cu, sizeof(*ptr));

	if (ptr != NULL) {
		tag__init(&ptr->tag, cu, die);
		struct dwarf_tag *dtag = tag__dwarf(&ptr->tag);
		dwarf_tag__set_attr_type(dtag, DWARF_TAG__REF_CONTAINING_TYPE, die, DW_AT_containing_type, cu);
	}

	return ptr;
}

static uint8_t encoding_to_float_type(uint64_t encoding)
{
	switch (encoding) {
	case DW_ATE_complex_float:	return BT_FP_CMPLX;
	case DW_ATE_float:		return BT_FP_SINGLE;
	case DW_ATE_imaginary_float:	return BT_FP_IMGRY;
	default:			return 0;
	}
}

static struct base_type *base_type__new(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	struct base_type *bt = tag__alloc(cu, sizeof(*bt));

	if (bt != NULL) {
		tag__init(&bt->tag, cu, die);
		bt->name = attr_string(die, DW_AT_name, conf);
		bt->bit_size = attr_numeric(die, DW_AT_byte_size) * 8;
		uint64_t encoding = attr_numeric(die, DW_AT_encoding);
		bt->is_bool = encoding == DW_ATE_boolean;
		bt->is_signed = (encoding == DW_ATE_signed) || (encoding == DW_ATE_signed_char);
		bt->is_varargs = false;
		bt->name_has_encoding = true;
		bt->float_type = encoding_to_float_type(encoding);
		INIT_LIST_HEAD(&bt->node);
	}

	return bt;
}

static struct array_type *array_type__new(Dwarf_Die *die, struct cu *cu)
{
	struct array_type *at = tag__alloc(cu, sizeof(*at));

	if (at != NULL) {
		tag__init(&at->tag, cu, die);
		at->dimensions = 0;
		at->nr_entries = NULL;
		at->is_vector	 = dwarf_hasattr(die, DW_AT_GNU_vector);
	}

	return at;
}

static struct string_type *string_type__new(Dwarf_Die *die, struct cu *cu)
{
	struct string_type *st = tag__alloc(cu, sizeof(*st));

	if (st != NULL) {
		tag__init(&st->tag, cu, die);
		st->nr_entries = attr_numeric(die, DW_AT_byte_size);
		if (st->nr_entries == 0)
			st->nr_entries = 1;
	}

	return st;
}

static void namespace__init(struct namespace *namespace, Dwarf_Die *die,
			    struct cu *cu, struct conf_load *conf)
{
	tag__init(&namespace->tag, cu, die);
	INIT_LIST_HEAD(&namespace->tags);
	INIT_LIST_HEAD(&namespace->annots);
	namespace->name  = attr_string(die, DW_AT_name, conf);
	namespace->tag.shared_tags = 0;
}

static struct namespace *namespace__new(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	struct namespace *namespace = tag__alloc(cu, sizeof(*namespace));

	if (namespace != NULL)
		namespace__init(namespace, die, cu, conf);

	return namespace;
}

static void type__init(struct type *type, Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	namespace__init(&type->namespace, die, cu, conf);
	__type__init(type);
	type->size		 = attr_numeric(die, DW_AT_byte_size);
	type->alignment		 = attr_alignment(die, conf);
	type->declaration	 = attr_numeric(die, DW_AT_declaration);
	tag__set_spec(&type->namespace.tag, die, cu);
	type->definition_emitted = 0;
	type->fwd_decl_emitted	 = 0;
	type->resized		 = 0;
	type->nr_members	 = 0;
	type->nr_static_members	 = 0;
	type->is_signed_enum	 = 0;

	Dwarf_Attribute attr;
	if (dwarf_attr(die, DW_AT_type, &attr) != NULL) {
		Dwarf_Die type_die;
		if (dwarf_formref_die(&attr, &type_die) != NULL) {
			uint64_t encoding = attr_numeric(&type_die, DW_AT_encoding);

			if (encoding == DW_ATE_signed || encoding == DW_ATE_signed_char)
				type->is_signed_enum = 1;
		}
	}
}

static struct type *type__new(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	struct type *type = tag__alloc(cu, sizeof(*type));

	if (type != NULL)
		type__init(type, die, cu, conf);

	return type;
}

static struct enumerator *enumerator__new(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	struct enumerator *enumerator = tag__alloc(cu, sizeof(*enumerator));

	if (enumerator != NULL) {
		tag__init(&enumerator->tag, cu, die);
		enumerator->name = attr_string(die, DW_AT_name, conf);
		enumerator->value = attr_numeric(die, DW_AT_const_value);
	}

	return enumerator;
}

static enum vscope dwarf__location(Dwarf_Die *die, uint64_t *addr, struct location *location)
{
	enum vscope scope = VSCOPE_UNKNOWN;

	if (attr_location(die, &location->expr, &location->exprlen) != 0)
		scope = VSCOPE_OPTIMIZED;
	else if (location->exprlen != 0) {
		Dwarf_Op *expr = location->expr;
		switch (expr->atom) {
		case DW_OP_addr:
		case DW_OP_addrx:
			scope = VSCOPE_GLOBAL;
			*addr = expr[0].number;

			if (location->exprlen == 2 &&
			    expr[1].atom == DW_OP_plus_uconst)
				*addr += expr[1].number;

			break;
		case DW_OP_reg1 ... DW_OP_reg31:
		case DW_OP_breg0 ... DW_OP_breg31:
			scope = VSCOPE_REGISTER;	break;
		case DW_OP_fbreg:
			scope = VSCOPE_LOCAL;	break;
		}
	}

	return scope;
}

enum vscope variable__scope(const struct variable *var)
{
	return var->scope;
}

const char *variable__scope_str(const struct variable *var)
{
	switch (var->scope) {
	case VSCOPE_LOCAL:	return "local";
	case VSCOPE_GLOBAL:	return "global";
	case VSCOPE_REGISTER:	return "register";
	case VSCOPE_OPTIMIZED:	return "optimized";
	default: break;
	};

	return "unknown";
}

static struct variable *variable__new(Dwarf_Die *die, struct cu *cu, struct conf_load *conf, int top_level)
{
	bool has_specification = dwarf_hasattr(die, DW_AT_specification);
	struct variable *var = tag__alloc(cu, sizeof(*var));

	if (var != NULL) {
		tag__init(&var->ip.tag, cu, die);
		var->name = attr_string(die, DW_AT_name, conf);
		/* variable is visible outside of its enclosing cu */
		var->external = dwarf_hasattr(die, DW_AT_external);
		/* non-defining declaration of an object */
		var->declaration = dwarf_hasattr(die, DW_AT_declaration);
		var->has_specification = has_specification;
		var->artificial = dwarf_hasattr(die, DW_AT_artificial);
		var->top_level = top_level;
		var->scope = VSCOPE_UNKNOWN;
		INIT_LIST_HEAD(&var->annots);
		var->ip.addr = 0;
		if (!var->declaration && cu->has_addr_info)
			var->scope = dwarf__location(die, &var->ip.addr, &var->location);
		if (has_specification) {
			tag__set_spec(&var->ip.tag, die, cu);
		}
	}

	return var;
}

static struct constant *constant__new(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	struct constant *constant = tag__alloc(cu, sizeof(*constant));

	if (constant != NULL) {
		tag__init(&constant->tag, cu, die);
		constant->name = attr_string(die, DW_AT_name, conf);
		constant->value = attr_numeric(die, DW_AT_const_value);
	}

	return constant;
}

static int tag__recode_dwarf_bitfield(struct tag *tag, struct cu *cu, uint16_t bit_size)
{
	int id;
	type_id_t short_id;
	struct tag *recoded;
	/* in all the cases the name is at the same offset */
	const char *name = namespace__name(tag__namespace(tag));

	switch (tag->tag) {
	case DW_TAG_typedef: {
		const struct dwarf_tag *dtag = tag__dwarf(tag);
		struct dwarf_tag *dtype = dwarf_cu__find_type_by_ref(cu->priv, dtag, type);

		if (dtype == NULL) {
			tag__print_type_not_found(tag);
			return -ENOENT;
		}

		struct tag *type = dtag__tag(dtype);

		id = tag__recode_dwarf_bitfield(type, cu, bit_size);
		if (id < 0)
			return id;

		struct type *new_typedef = cu__tag_alloc(cu, sizeof(*new_typedef));
		if (new_typedef == NULL)
			return -ENOMEM;

		recoded = (struct tag *)new_typedef;
		recoded->tag = DW_TAG_typedef;
		recoded->type = id;
		new_typedef->namespace.name = tag__namespace(tag)->name;
	}
		break;

	case DW_TAG_const_type:
	case DW_TAG_volatile_type:
	case DW_TAG_atomic_type: {
		const struct dwarf_tag *dtag = tag__dwarf(tag);
		struct dwarf_tag *dtype = dwarf_cu__find_type_by_ref(cu->priv, dtag, type);

		if (dtype == NULL) {
			tag__print_type_not_found(tag);
			return -ENOENT;
		}

		struct tag *type = dtag__tag(dtype);

		id = tag__recode_dwarf_bitfield(type, cu, bit_size);
		if (id >= 0 && (uint32_t)id == tag->type)
			return id;

		recoded = cu__tag_alloc(cu, sizeof(*recoded));
		if (recoded == NULL)
			return -ENOMEM;

		recoded->tag = DW_TAG_volatile_type;
		recoded->type = id;
	}
		break;

	case DW_TAG_base_type:
		/*
		 * Here we must search on the final, core cu, not on
		 * the dwarf_cu as in dwarf there are no such things
		 * as base_types of less than 8 bits, etc.
		 */
		recoded = cu__find_base_type_by_name_and_size(cu, name, bit_size, &short_id);
		if (recoded != NULL)
			return short_id;

		struct base_type *new_bt = cu__tag_alloc(cu, sizeof(*new_bt));
		if (new_bt == NULL)
			return -ENOMEM;

		recoded = (struct tag *)new_bt;
		recoded->tag = DW_TAG_base_type;
		recoded->top_level = 1;
		new_bt->name = strdup(name);
		new_bt->bit_size = bit_size;
		break;

	case DW_TAG_enumeration_type:
		/*
		 * Here we must search on the final, core cu, not on
		 * the dwarf_cu as in dwarf there are no such things
		 * as enumeration_types of less than 8 bits, etc.
		 */
		recoded = cu__find_enumeration_by_name_and_size(cu, name, bit_size, &short_id);
		if (recoded != NULL)
			return short_id;

		struct type *alias = tag__type(tag);
		struct type *new_enum = cu__tag_alloc(cu, sizeof(*new_enum));
		if (new_enum == NULL)
			return -ENOMEM;

		recoded = (struct tag *)new_enum;
		recoded->tag = DW_TAG_enumeration_type;
		recoded->top_level = 1;
		new_enum->nr_members = alias->nr_members;
		/*
		 * Share the tags
		 */
		new_enum->namespace.tags.next = &alias->namespace.tags;
		new_enum->namespace.tag.shared_tags = 1;
		new_enum->namespace.name = strdup(name);
		new_enum->size = bit_size;
		break;
	default:
		fprintf(stderr, "%s: tag=%s, name=%s, bit_size=%d\n",
			__func__, dwarf_tag_name(tag->tag),
			name, bit_size);
		return -EINVAL;
	}

	uint32_t new_id;
	if (cu__add_tag(cu, recoded, &new_id) == 0)
		return new_id;

	cu__free(cu, recoded);
	return -ENOMEM;
}

static bool die__tag_is_annotation(Dwarf_Die *die)
{
	return tag__is_annotation(dwarf_tag(die));
}

static int add_tag_annotation(Dwarf_Die *die, int component_idx, struct conf_load *conf,
			       struct list_head *head)
{
	struct llvm_annotation *annot;
	const char *name;

	if (conf->skip_encoding_btf_decl_tag)
		return 0;

	/* Only handle btf_decl_tag annotation for now. */
	name = attr_string(die, DW_AT_name, conf);
	if (strcmp(name, "btf_decl_tag") != 0)
		return 0;

	annot = zalloc(sizeof(*annot));
	if (!annot)
		return -ENOMEM;

	annot->value = attr_string(die, DW_AT_const_value, conf);
	annot->component_idx = component_idx;
	list_add_tail(&annot->node, head);
	return 0;
}

static int add_child_llvm_annotations(Dwarf_Die *die, int component_idx,
				      struct conf_load *conf, struct list_head *head)
{
	Dwarf_Die child;
	int ret;

	if (!dwarf_haschildren(die) || dwarf_child(die, &child) != 0)
		return 0;

	die = &child;
	do {
		if (!die__tag_is_annotation(die))
			continue;

		ret = add_tag_annotation(die, component_idx, conf, head);
		if (ret)
			return ret;
	} while (dwarf_siblingof(die, die) == 0);

	return 0;
}

/*
 * Handle gcc style btf_decl_tag annotations attached directly to a DIE via
 * the DW_AT_GNU_annotation attribute chain: functions, function parameters
 * and struct/union members.
 *
 * Note: gcc does not yet emit decl tags for a whole struct/union or for a
 * typedef, so calling this on such a DIE is harmless - the attribute is
 * simply absent and the chain is empty.
 *
 * Pointers (btf_type_tag) are handled separately, inline in
 * die__create_new_pointer_tag().
 */
static int add_gnu_annotation_chain(Dwarf_Die *die, int component_idx,
				    struct conf_load *conf, struct list_head *head)
{
	Dwarf_Attribute attr;
	Dwarf_Die annot_die;

	while (dwarf_attr(die, DW_AT_GNU_annotation, &attr) != NULL) {
		if (dwarf_formref_die(&attr, &annot_die) == NULL)
			break;
		if (dwarf_tag(&annot_die) != DW_TAG_GNU_annotation)
			break;

		int ret = add_tag_annotation(&annot_die, component_idx, conf, head);
		if (ret)
			return ret;

		die = &annot_die;
	}

	return 0;
}

int class_member__dwarf_recode_bitfield(struct class_member *member,
					struct cu *cu)
{
	struct dwarf_tag *dtag = tag__dwarf(&member->tag);
	struct dwarf_tag *type = dwarf_cu__find_type_by_ref(cu->priv, dtag, type);
	int recoded_type_id;

	if (type == NULL)
		return -ENOENT;

	recoded_type_id = tag__recode_dwarf_bitfield(dtag__tag(type), cu, member->bitfield_size);
	if (recoded_type_id < 0)
		return recoded_type_id;

	member->tag.type = recoded_type_id;
	return 0;
}

static struct class_member *class_member__new(Dwarf_Die *die, struct cu *cu,
					      bool in_union, struct conf_load *conf)
{
	struct class_member *member = tag__alloc(cu, sizeof(*member));

	if (member != NULL) {
		tag__init(&member->tag, cu, die);
		member->name = attr_string(die, DW_AT_name, conf);
		member->alignment = attr_alignment(die, conf);

		Dwarf_Attribute attr;

		member->has_bit_offset = dwarf_attr(die, DW_AT_data_bit_offset, &attr) != NULL;

		if (member->has_bit_offset) {
			member->bit_offset = __attr_offset(&attr);
			// byte_offset and bitfield_offset will be recalculated later, when
			// we discover the size of this bitfield base type.
		} else {
			if (dwarf_attr(die, DW_AT_data_member_location, &attr) != NULL) {
				member->byte_offset = __attr_offset(&attr);
			} else {
				member->is_static = !in_union;
			}

			/*
			 * Bit offset calculated here is valid only for byte-aligned
			 * fields. For bitfields on little-endian archs we need to
			 * adjust them taking into account byte size of the field,
			 * which might not be yet known. So we'll re-calculate bit
			 * offset later, in class_member__cache_byte_size.
			 */
			member->bit_offset = member->byte_offset * 8;
			member->bitfield_offset = attr_numeric(die, DW_AT_bit_offset);
		}

		/*
		 * If DW_AT_byte_size is not present, byte size will be
		 * determined later in class_member__cache_byte_size using
		 * base integer/enum type
		 */
		member->byte_size = attr_numeric(die, DW_AT_byte_size);
		member->bitfield_size = attr_numeric(die, DW_AT_bit_size);
		member->bit_hole = 0;
		member->bitfield_end = 0;
		member->visited = 0;

		if (!cu__is_c(cu)) {
			member->accessibility = attr_numeric(die, DW_AT_accessibility);
			member->const_value   = attr_numeric(die, DW_AT_const_value);
			member->virtuality    = attr_numeric(die, DW_AT_virtuality);
		}
		member->hole = 0;
	}

	return member;
}

/* How many function parameters are passed via registers?  Used below in
 * determining if an argument has been optimized out or if it is simply
 * an argument > cu__nr_register_params().  Making cu__nr_register_params()
 * return 0 allows unsupported architectures to skip tagging optimized-out
 * values.
 */
static int arch__nr_register_params(const GElf_Ehdr *ehdr)
{
	switch (ehdr->e_machine) {
	case EM_S390:	 return 5;
	case EM_SPARC:
	case EM_SPARCV9:
	case EM_X86_64:	 return 6;
	case EM_AARCH64:
	case EM_ARC:
	case EM_ARM:
	case EM_MIPS:
	case EM_PPC:
	case EM_PPC64:
	case EM_RISCV:	 return 8;
	default:	 break;
	}

	return 0;
}

/* map from parameter index (0 for first, ...) to expected DW_OP_reg.
 * This will allow us to identify cases where optimized-out parameters
 * interfere with expectations about register contents on function
 * entry.
 */
static void arch__set_register_params(const GElf_Ehdr *ehdr, struct cu *cu)
{
	memset(cu->register_params, -1, sizeof(cu->register_params));

	switch (ehdr->e_machine) {
	case EM_S390:
		/* https://github.com/IBM/s390x-abi/releases/download/v1.6/lzsabi_s390x.pdf */
		cu->register_params[0] = DW_OP_reg2;	// %r2
		cu->register_params[1] = DW_OP_reg3;	// %r3
		cu->register_params[2] = DW_OP_reg4;	// %r4
		cu->register_params[3] = DW_OP_reg5;	// %r5
		cu->register_params[4] = DW_OP_reg6;	// %r6
		return;
	case EM_X86_64:
		/* //en.wikipedia.org/wiki/X86_calling_conventions#System_V_AMD64_ABI */
		cu->register_params[0] = DW_OP_reg5;	// %rdi
		cu->register_params[1] = DW_OP_reg4;	// %rsi
		cu->register_params[2] = DW_OP_reg1;	// %rdx
		cu->register_params[3] = DW_OP_reg2;	// %rcx
		cu->register_params[4] = DW_OP_reg8;	// %r8
		cu->register_params[5] = DW_OP_reg9;	// %r9
		return;
	case EM_ARM:
		/* https://github.com/ARM-software/abi-aa/blob/main/aapcs32/aapcs32.rst#machine-registers */
	case EM_AARCH64:
		/* https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst#machine-registers */
		cu->register_params[0] = DW_OP_reg0;
		cu->register_params[1] = DW_OP_reg1;
		cu->register_params[2] = DW_OP_reg2;
		cu->register_params[3] = DW_OP_reg3;
		cu->register_params[4] = DW_OP_reg4;
		cu->register_params[5] = DW_OP_reg5;
		cu->register_params[6] = DW_OP_reg6;
		cu->register_params[7] = DW_OP_reg7;
		return;
	default:
		return;
	}
}

static bool arch__agg_use_two_regs(const GElf_Ehdr *ehdr)
{
	switch (ehdr->e_machine) {
	case EM_S390:
		return false;
	default:
		return true;
	}
}

/*
 * Some ABIs require an argument whose alignment is twice the register size to
 * start on an even-numbered argument register, leaving a hole when the next
 * free register is an odd one. For example, on arm64,
 *	u64 f(u64 a, __int128 v, u64 b)
 * passes a in x0, v in x2:x3 -- skipping x1 -- and b in x4.
 */
static bool arch__arg_align_two_regs(const GElf_Ehdr *ehdr)
{
	switch (ehdr->e_machine) {
	case EM_AARCH64:
		return true;
	default:
		return false;
	}
}

/*
 * Architectures whose argument register mapping has been validated for
 * matching clang parameter locations and reconstructing true signatures.
 * Other architectures keep only the basic optimized-out detection.
 */
static bool arch__param_loc_supported(const GElf_Ehdr *ehdr)
{
	switch (ehdr->e_machine) {
	case EM_X86_64:
	case EM_AARCH64:
		return true;
	default:
		return false;
	}
}

static struct template_type_param *template_type_param__new(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	struct template_type_param *ttparm = tag__alloc(cu, sizeof(*ttparm));

	if (ttparm != NULL) {
		tag__init(&ttparm->tag, cu, die);
		ttparm->name = attr_string(die, DW_AT_name, conf);
	}

	return ttparm;
}

static struct template_value_param *template_value_param__new(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	struct template_value_param *tvparm = tag__alloc(cu, sizeof(*tvparm));

	if (tvparm != NULL) {
		tag__init(&tvparm->tag, cu, die);
		tvparm->name = attr_string(die, DW_AT_name, conf);
		tvparm->const_value = attr_numeric(die, DW_AT_const_value);
		tvparm->default_value = attr_numeric(die, DW_AT_default_value);
	}

	return tvparm;
}

static int template_parameter_pack__load_params(struct template_parameter_pack *pack, Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	Dwarf_Die child;

	if (!dwarf_haschildren(die) || dwarf_child(die, &child) != 0)
		return 0;

	die = &child;
	do {
		if (dwarf_tag(die) != DW_TAG_template_type_parameter) {
			cu__tag_not_handled(cu, die);
			continue;
		}

		struct template_type_param *param = template_type_param__new(die, cu, conf);

		if (param == NULL)
			return -1;

		template_parameter_pack__add(pack, param);
	} while (dwarf_siblingof(die, die) == 0);

	return 0;
}

static struct template_parameter_pack *template_parameter_pack__new(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	struct template_parameter_pack *pack = tag__alloc(cu, sizeof(*pack));

	if (pack != NULL) {
		tag__init(&pack->tag, cu, die);

		pack->name = attr_string(die, DW_AT_name, conf);
		INIT_LIST_HEAD(&pack->params);

		if (template_parameter_pack__load_params(pack, die, cu, conf)) {
			template_parameter_pack__delete(pack, cu);
			pack = NULL;
		}
	}

	return pack;
}

static struct variant_part *variant_part__new(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	struct variant_part *vpart = tag__alloc(cu, sizeof(*vpart));

	if (vpart != NULL) {
		tag__init(&vpart->tag, cu, die);
		INIT_LIST_HEAD(&vpart->variants);
	}

	return vpart;
}

/* Returns number of locations found or negative value for errors. */
static ptrdiff_t __dwarf_getlocations(Dwarf_Attribute *attr,
				      ptrdiff_t offset, Dwarf_Addr *basep,
				      Dwarf_Addr *startp, Dwarf_Addr *endp,
				      Dwarf_Op **expr, size_t *exprlen)
{
	int ret;

#if _ELFUTILS_PREREQ(0, 157)
	ret = dwarf_getlocations(attr, offset, basep, startp, endp, expr, exprlen);
#else
	if (offset == 0) {
		ret = dwarf_getlocation(attr, expr, exprlen);
		if (ret == 0)
			ret = 1;
	}
#endif
	return ret;
}

#define PARAMETER_UNKNOWN_REG -1

static int __get_type_byte_size(Dwarf_Die *die, struct cu *cu)
{
	Dwarf_Attribute attr;
	if (dwarf_attr(die, DW_AT_type, &attr) == NULL)
		return 0;

	Dwarf_Die type_die;
	if (dwarf_formref_die(&attr, &type_die) == NULL)
		return 0;

	/* A type does not have byte_size.
	 * 0x000dac83: DW_TAG_formal_parameter
			 DW_AT_location        (indexed (0x385) loclist = 0x00016175:
			   [0xffff800080098cb0, 0xffff800080098cb4): DW_OP_breg8 W8+0
			   [0xffff800080098cb4, 0xffff800080098ff4): DW_OP_breg31 WSP+16, DW_OP_deref
			   [0xffff800080099054, 0xffff80008009908c): DW_OP_breg31 WSP+16, DW_OP_deref)
			 DW_AT_name    ("ubuf")
			 DW_AT_decl_file       ("/home/yhs/work/bpf-next/arch/arm64/kernel/ptrace.c")
			 DW_AT_decl_line       (886)
			 DW_AT_type    (0x000d467e "const void *")

	  * 0x000d467e: DW_TAG_pointer_type
			  DW_AT_type      (0x000c4320 "const void")

	  * 0x000c4320: DW_TAG_const_type
	  */
	if (dwarf_tag(&type_die) == DW_TAG_pointer_type)
		return cu->addr_size;

	uint64_t bsize = attr_numeric(&type_die, DW_AT_byte_size);
	if (bsize == 0)
		return __get_type_byte_size(&type_die, cu);

	return bsize;
}

static int get_type_byte_size(Dwarf_Die *die, struct cu *cu)
{
	int byte_size = 0;

	Dwarf_Attribute attr;
	if (dwarf_attr(die, DW_AT_abstract_origin, &attr)) {
		Dwarf_Die origin;
		if (dwarf_formref_die(&attr, &origin))
			byte_size = __get_type_byte_size(&origin, cu);
	} else {
		byte_size = __get_type_byte_size(die, cu);
	}
	return byte_size;
}

/* Traverse the parameter type until finding the member type which has expected
 * struct type offset.
 */
static Dwarf_Die *get_member_with_offset(Dwarf_Die *die, int offset, Dwarf_Die *member_die)
{
	Dwarf_Attribute attr;
	if (dwarf_attr(die, DW_AT_type, &attr) == NULL)
		return NULL;

	Dwarf_Die type_die;
	if (dwarf_formref_die(&attr, &type_die) == NULL)
		return NULL;

	uint64_t bsize = attr_numeric(&type_die, DW_AT_byte_size);
	if (bsize == 0)
		return get_member_with_offset(&type_die, offset, member_die);

	if (dwarf_tag(&type_die) != DW_TAG_structure_type)
		return NULL;

	if (!dwarf_haschildren(&type_die) || dwarf_child(&type_die, member_die) != 0)
		return NULL;
	do {
		if (dwarf_tag(member_die) != DW_TAG_member)
			continue;

		Dwarf_Attribute attr;
		Dwarf_Off bit_offset;

		if (dwarf_attr(member_die, DW_AT_data_bit_offset, &attr) != NULL)
			bit_offset = __attr_offset(&attr);
		else if (dwarf_attr(member_die, DW_AT_data_member_location, &attr) != NULL)
			bit_offset = __attr_offset(&attr) * 8;
		else
			continue;

		if (bit_offset == offset * 8)
			return member_die;
	} while (dwarf_siblingof(member_die, member_die) == 0);

	return NULL;
}

static bool dwarf_op__is_reg(unsigned int atom)
{
	return atom >= DW_OP_reg0 && atom <= DW_OP_reg31;
}

static bool dwarf_expr__has_stack_value(Dwarf_Op *expr, size_t exprlen)
{
	for (size_t i = 1; i < exprlen; i++) {
		if (expr[i].atom == DW_OP_stack_value)
			return true;
	}
	return false;
}

static uint8_t parameter__loc_size(const struct parameter *parm, const struct cu *cu)
{
	uint16_t size = parm->type_byte_size ?: cu->addr_size;

	/* BTF_LOC_PARAM can describe values up to 16 bytes. */
	if (size == 0 || size > 16)
		return 0;
	return size;
}

static bool dwarf_op__const_signed(unsigned int atom)
{
	switch (atom) {
	case DW_OP_const1s:
	case DW_OP_const2s:
	case DW_OP_const4s:
	case DW_OP_const8s:
	case DW_OP_consts:
		return true;
	default:
		return false;
	}
}

static int64_t dwarf_op__snumber(const Dwarf_Op *op)
{
	return (int64_t)(Dwarf_Sword)op->number;
}

static uint64_t dwarf_op__const_value(const Dwarf_Op *op)
{
	if (dwarf_op__const_signed(op->atom))
		return (uint64_t)dwarf_op__snumber(op);
	return op->number;
}

static void parameter__set_loc_reg(struct parameter *parm, int reg)
{
	if (parm->loc_reg == PARAMETER_UNKNOWN_REG)
		parm->loc_reg = reg;
}

static void parameter__record_loc_reg(struct parameter *parm, int reg,
				      int64_t offset, bool is_deref,
				      uint8_t size)
{
	if (reg < DW_OP_reg0 || !size)
		return;

	parameter__set_loc_reg(parm, reg);

	if (parm->loc_reg != reg)
		return;
	if (offset < INT32_MIN || offset > INT32_MAX)
		return;

	parm->loc_offset = offset;
	parm->loc_deref = is_deref;
	parm->loc_size = size;
}

static void parameter__record_loc_reg_pair(struct parameter *parm, int reg,
					   int reg2)
{
	uint16_t size = parm->type_byte_size;

	/* LOC_PARAM supports a complete two-register value of up to 16 bytes. */
	if (reg < DW_OP_reg0 || reg2 < DW_OP_reg0 || !size || size > 16)
		return;

	parm->loc_reg = reg;
	parm->loc_reg2 = reg2;
	parm->loc_offset = 0;
	parm->loc_deref = 0;
	parm->loc_size = size;
}

static void parameter__record_loc_const(struct parameter *parm, uint64_t value,
					uint8_t size, bool is_signed,
					bool is_addr)
{
	if (!size)
		return;

	parm->loc_const_value = 1;
	parm->loc_value = value;
	parm->loc_size = size;
	parm->loc_signed = is_signed;
	parm->loc_addr = is_addr;
}

static bool parameter__record_attr_const_value(Dwarf_Attribute *attr,
					       struct cu *cu,
					       struct parameter *parm)
{
	Dwarf_Sword svalue;
	Dwarf_Word uvalue;

	if (dwarf_formudata(attr, &uvalue) == 0) {
		parm->loc_value = uvalue;
		parm->loc_size = parameter__loc_size(parm, cu);
		parm->loc_signed = 0;
		parm->loc_addr = 0;
		return true;
	}

	if (dwarf_formsdata(attr, &svalue) == 0) {
		parm->loc_value = (uint64_t)svalue;
		parm->loc_size = parameter__loc_size(parm, cu);
		parm->loc_signed = 1;
		parm->loc_addr = 0;
		return true;
	}

	return false;
}

static void parameter__set_field_bit(unsigned long *fields, int byte_offset)
{
	if (byte_offset >= 0 && byte_offset < (int)(sizeof(*fields) * 8))
		*fields |= 1UL << byte_offset;
}

static void parameter__record_true_sig_member(struct parameter *parm, Dwarf_Die *die,
					      int field_offset, struct conf_load *conf)
{
	Dwarf_Die member_die;

	if (parm->true_sig_member_name)
		return;
	if (!parm->name)
		return;
	if (!get_member_with_offset(die, field_offset, &member_die))
		return;

	parm->true_sig_member_name = attr_string(&member_die, DW_AT_name, conf);
	if (!parm->true_sig_member_name)
		return;

	bool is_alt;
	parm->true_sig_type_from_types = attr_type(&member_die, DW_AT_type, &parm->true_sig_type, &is_alt);
	parm->true_sig_type_from_alt = is_alt;
	if (parm->true_sig_type == 0)
		parm->true_sig_member_name = NULL;
}

static void parameter__finish_piece_decode(struct parameter *parm, Dwarf_Die *die,
					   struct conf_load *conf, struct cu *cu)
{
	unsigned long first = parm->first_reg_fields;
	unsigned long second = parm->second_reg_fields;
	int field_offset;

	if (!first && !second)
		return;
	if (first && second)
		return;
	if (__builtin_popcountl(first) >= 2 || __builtin_popcountl(second) >= 2)
		return;

	if (__builtin_popcountl(first) == 1)
		field_offset = __builtin_ctzl(first);
	else
		field_offset = cu->addr_size + __builtin_ctzl(second);

	parameter__record_true_sig_member(parm, die, field_offset, conf);
}

/* For aggregate parameters represented by pieces, first_reg_fields and
 * second_reg_fields record the byte offsets materialized in each ABI register.
 * The later function-level pass decides whether the source aggregate is still
 * ABI-preserved or should be replaced by the single used member candidate.
 */
static void parameter__multi_exprs(Dwarf_Op *expr, int loc_num, struct cu *cu,
				   size_t exprlen, struct parameter *parm)
{
	int regs[2], nregs = 0;
	uint64_t piece_size = 0;
	bool reg_pieces = true;

	switch (expr[0].atom) {
	case DW_OP_lit0 ... DW_OP_lit31:
	case DW_OP_constu:
	case DW_OP_consts:
		if (loc_num == 0) {
			uint64_t value = expr[0].atom;

			if (expr[0].atom >= DW_OP_lit0 && expr[0].atom <= DW_OP_lit31)
				value -= DW_OP_lit0;
			else
				value = dwarf_op__const_value(&expr[0]);
			parameter__record_loc_const(parm, value,
						    parameter__loc_size(parm, cu),
						    dwarf_op__const_signed(expr[0].atom), false);
		}
		return;
	}

	if (parm->type_byte_size <= cu->addr_size || !cu->agg_use_two_regs) {
		bool had_stack_value = dwarf_expr__has_stack_value(expr, exprlen);
		uint8_t size = parameter__loc_size(parm, cu);

		switch (expr[0].atom) {
		case DW_OP_reg0 ... DW_OP_reg31:
			if (loc_num == 0)
				parameter__record_loc_reg(parm, expr[0].atom, 0, false, size);
			return;
		case DW_OP_breg0 ... DW_OP_breg31:
			if (loc_num == 0)
				parameter__record_loc_reg(parm,
							  expr[0].atom - DW_OP_breg0 + DW_OP_reg0,
							  dwarf_op__snumber(&expr[0]),
							  !had_stack_value, size);
			return;
		default:
			return;
		}
	}

	int off = 0;
	for (size_t i = 0; i < exprlen; i++) {
		if (expr[i].atom == DW_OP_piece) {
			if (i == 0 || !dwarf_op__is_reg(expr[i - 1].atom))
				reg_pieces = false;
			else
				piece_size += expr[i].number;
			int num = expr[i].number;

			if (i == 0) {
				off = num;
				continue;
			}

			if (off < cu->addr_size)
				parameter__set_field_bit(&parm->first_reg_fields, off);
			else
				parameter__set_field_bit(&parm->second_reg_fields, off - cu->addr_size);
			off += num;
		} else if (dwarf_op__is_reg(expr[i].atom)) {
			int reg = expr[i].atom - DW_OP_reg0;

			if (nregs < ARRAY_SIZE(regs))
				regs[nregs++] = reg;
			else
				reg_pieces = false;
			if (off < cu->addr_size || parm->loc_reg == PARAMETER_UNKNOWN_REG) {
				uint8_t size = parameter__loc_size(parm, cu);

				parameter__record_loc_reg(parm, expr[i].atom, 0, false, size);
			}
		} else {
			reg_pieces = false;
		}
	}

	if (loc_num == 0 && reg_pieces && nregs == ARRAY_SIZE(regs) &&
	    piece_size == parm->type_byte_size)
		parameter__record_loc_reg_pair(parm, DW_OP_reg0 + regs[0],
					       DW_OP_reg0 + regs[1]);
}

static void parameter__decode_location(Dwarf_Attribute *attr, struct conf_load *conf,
				       struct cu *cu, Dwarf_Die *die,
				       struct parameter *parm)
{
	Dwarf_Addr base, start, end;
	Dwarf_Op *expr, *entry_ops;
	Dwarf_Attribute entry_attr;
	size_t exprlen, entry_len;
	ptrdiff_t offset = 0;
	int loc_num = -1;

	libdw__lock_lock();
	while ((offset = __dwarf_getlocations(attr, offset, &base, &start, &end, &expr, &exprlen)) > 0) {
		bool had_stack_value = false, had_deref = false;
		uint8_t size = 0;

		loc_num++;
		if (exprlen == 0)
			continue;

		/*
		 * Expressions can have form
		 * DW_OP_fbreg -40, DW_OP_stack_value ; or
		 * DW_OP_fbreg -40, DW_OP_deref[_size], DW_OP_stack_value
		 *
		 * In the absence of the stack value, breg/fbreg are
		 * implicitly dereferences; with it they are non-dereference
		 * calculations of register + offset.  So below we mark
		 * dereferences as either explicit (from DW_OP_deref*)
		 * or implicit (!had_stack_value for fbreg/breg).
		 */
		had_stack_value = expr[exprlen - 1].atom == DW_OP_stack_value;
		if (had_stack_value)
			exprlen--;
		if (exprlen > 0) {
			had_deref = expr[exprlen - 1].atom == DW_OP_deref ||
				    expr[exprlen - 1].atom == DW_OP_deref_size;
			if (had_deref)
				exprlen--;
		}
		if (exprlen == 0)
			continue;

		if (exprlen != 1) {
			parameter__multi_exprs(expr, loc_num, cu, exprlen, parm);
			continue;
		}

		size = parameter__loc_size(parm, cu);

		switch (expr->atom) {
		case DW_OP_reg0 ... DW_OP_reg31:
			if (loc_num == 0)
				parameter__record_loc_reg(parm, expr->atom, 0, false, size);
			break;
		case DW_OP_breg0 ... DW_OP_breg31:
			if (loc_num == 0)
				parameter__record_loc_reg(parm,
							  expr->atom - DW_OP_breg0 + DW_OP_reg0,
							  dwarf_op__snumber(expr),
							  had_deref || !had_stack_value,
							  size);
			break;
		case DW_OP_fbreg:
			if (loc_num == 0 && size) {
				int64_t loc_offset = dwarf_op__snumber(expr);

				parm->loc_stack = 1;
				if (loc_offset >= INT32_MIN && loc_offset <= INT32_MAX)
					parm->loc_offset = (int32_t)loc_offset;
				parm->loc_size = size;
				parm->loc_deref = had_deref || !had_stack_value;
			}
			break;
		case DW_OP_lit0 ... DW_OP_lit31:
			if (loc_num == 0)
				parameter__record_loc_const(parm, expr->atom - DW_OP_lit0,
							    size, false, false);
			break;
		case DW_OP_const1u ... DW_OP_consts:
			if (loc_num == 0)
				parameter__record_loc_const(parm, dwarf_op__const_value(expr),
							    size,
							    dwarf_op__const_signed(expr->atom),
							    false);
			break;
		case DW_OP_addr:
			if (loc_num == 0)
				parameter__record_loc_const(parm, expr->number, cu->addr_size,
							    false, true);
			break;
		case DW_OP_entry_value:
		case DW_OP_GNU_entry_value:
			if (dwarf_getlocation_attr(attr, expr, &entry_attr) == 0 &&
			    dwarf_getlocation(&entry_attr, &entry_ops, &entry_len) == 0 &&
			    entry_len == 1 && dwarf_op__is_reg(entry_ops->atom))
				parameter__record_loc_reg(parm, entry_ops->atom, 0, false, size);
			break;
		}
	}
	libdw__lock_unlock();

	parameter__finish_piece_decode(parm, die, conf, cu);
}

static struct parameter *parameter__new(Dwarf_Die *die, struct cu *cu, struct conf_load *conf,
					struct ftype *ftype, int param_idx,
					bool decode_location)
{
	struct parameter *parm = tag__alloc(cu, sizeof(*parm));

	if (parm != NULL) {
		Dwarf_Attribute attr;

		tag__init(&parm->tag, cu, die);
		parm->name = attr_string(die, DW_AT_name, conf);
		parm->idx = param_idx;
		parm->loc_reg = PARAMETER_UNKNOWN_REG;
		parm->loc_reg2 = PARAMETER_UNKNOWN_REG;
		if (!decode_location)
			return parm;

		parm->type_byte_size = get_type_byte_size(die, cu);
		parm->passed_in_memory = parm->type_byte_size >
			(cu->agg_use_two_regs ? 2 * cu->addr_size : cu->addr_size);

		/* Parameters which use DW_AT_abstract_origin to point at
		 * the original parameter definition (with no name in the DIE)
		 * are the result of later DWARF generation during compilation
		 * so often better take into account if arguments were
		 * optimized out.
		 *
		 * By checking that locations for parameters that are expected
		 * to be passed as registers are actually passed as registers,
		 * we can spot optimized-out parameters.
		 *
		 * It can also be the case that a parameter DIE has
		 * a constant value attribute reflecting optimization or
		 * has no location attribute.
		 *
		 * From the DWARF spec:
		 *
		 * "4.1.10
		 *
		 * A DW_AT_const_value attribute for an entry describing a
		 * variable or formal parameter whose value is constant and not
		 * represented by an object in the address space of the program,
		 * or an entry describing a named constant. (Note
		 * that such an entry does not have a location attribute.)"
		 *
		 * So we can also use the absence of a location for a parameter
		 * as evidence it has been optimized out.  This info will
		 * need to be shared between a parameter and any abstract
		 * origin references however, since gcc can have location
		 * information in the parameter that refers back to the original
		 * via abstract origin, so we need to share location presence
		 * between these parameter representations.  See
		 * ftype__recode_dwarf_types() below for how this is handled.
		 */
		parm->has_const_value = dwarf_attr(die, DW_AT_const_value, &attr) != NULL;
		if (parm->has_const_value)
			parameter__record_attr_const_value(&attr, cu, parm);
		parm->has_loc = dwarf_attr(die, DW_AT_location, &attr) != NULL;
		if (parm->has_loc)
			parameter__decode_location(&attr, conf, cu, die, parm);
	}

	return parm;
}

static int formal_parameter_pack__load_params(struct formal_parameter_pack *pack, Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	Dwarf_Die child;

	if (!dwarf_haschildren(die) || dwarf_child(die, &child) != 0)
		return 0;

	die = &child;
	do {
		if (dwarf_tag(die) != DW_TAG_formal_parameter) {
			cu__tag_not_handled(cu, die);
			continue;
		}

		struct parameter *param = parameter__new(die, cu, conf, NULL, -1, false);

		if (param == NULL)
			return -1;

		formal_parameter_pack__add(pack, param);
	} while (dwarf_siblingof(die, die) == 0);

	return 0;
}

static struct formal_parameter_pack *formal_parameter_pack__new(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	struct formal_parameter_pack *pack = tag__alloc(cu, sizeof(*pack));

	if (pack != NULL) {
		tag__init(&pack->tag, cu, die);

		INIT_LIST_HEAD(&pack->params);

		if (formal_parameter_pack__load_params(pack, die, cu, conf)) {
			formal_parameter_pack__delete(pack, cu);
			pack = NULL;
		}
	}

	return pack;
}

static struct inline_expansion *inline_expansion__new(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	struct inline_expansion *exp = tag__alloc(cu, sizeof(*exp));

	if (exp != NULL) {
		struct dwarf_tag *dtag = tag__dwarf(&exp->ip.tag);
		Dwarf_Attribute attr_orig;

		tag__init(&exp->ip.tag, cu, die);
		dtag->decl_file = attr_string(die, DW_AT_call_file, conf);
		dtag->decl_line = attr_numeric(die, DW_AT_call_line);
		dwarf_tag__set_attr_type(dtag, DWARF_TAG__REF_TYPE, die, DW_AT_abstract_origin, cu);
		exp->name = NULL;
		if (dwarf_attr(die, DW_AT_abstract_origin, &attr_orig)) {
			Dwarf_Die die_orig;

			if (dwarf_formref_die(&attr_orig, &die_orig) &&
			    dwarf_tag(&die_orig) == DW_TAG_subprogram)
				exp->name = attr_string(&die_orig, DW_AT_name, conf);
		}

		exp->ip.addr = 0;
		exp->high_pc = 0;
		exp->nr_parms = 0;
		INIT_LIST_HEAD(&exp->parms);

		if (!cu->has_addr_info)
			goto out;

		if (dwarf_lowpc(die, &exp->ip.addr))
			exp->ip.addr = 0;
		if (dwarf_highpc(die, &exp->high_pc))
			exp->high_pc = 0;

		exp->size = exp->high_pc - exp->ip.addr;
		if (exp->size == 0) {
			Dwarf_Addr base, start;
			ptrdiff_t offset = 0;

			while (1) {
				offset = dwarf_ranges(die, offset, &base, &start,
						      &exp->high_pc);
				start = (unsigned long)start;
				exp->high_pc = (unsigned long)exp->high_pc;
				if (offset <= 0)
					break;
				exp->size += exp->high_pc - start;
				if (exp->ip.addr == 0)
					exp->ip.addr = start;
			}
		}
	}
out:
	return exp;
}

static struct label *label__new(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	struct label *label = tag__alloc(cu, sizeof(*label));

	if (label != NULL) {
		tag__init(&label->ip.tag, cu, die);
		label->name = attr_string(die, DW_AT_name, conf);
		if (!cu->has_addr_info || dwarf_lowpc(die, &label->ip.addr))
			label->ip.addr = 0;
	}

	return label;
}

static struct class *class__new(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	struct class *class = tag__alloc(cu, sizeof(*class));

	if (class != NULL) {
		type__init(&class->type, die, cu, conf);
		INIT_LIST_HEAD(&class->vtable);
		class->nr_vtable_entries =
		  class->nr_holes =
		  class->nr_bit_holes =
		  class->padding =
		  class->bit_padding = 0;
		class->priv = NULL;
	}

	return class;
}

static void lexblock__init(struct lexblock *block, struct cu *cu,
			   Dwarf_Die *die)
{
	Dwarf_Off high_pc;

	if (!cu->has_addr_info || dwarf_lowpc(die, &block->ip.addr)) {
		block->ip.addr = 0;
		block->size = 0;
	} else if (dwarf_highpc(die, &high_pc))
		block->size = 0;
	else
		block->size = high_pc - block->ip.addr;

	INIT_LIST_HEAD(&block->tags);

	block->size_inline_expansions =
	block->nr_inline_expansions =
		block->nr_labels =
		block->nr_lexblocks =
		block->nr_variables = 0;
}

static struct lexblock *lexblock__new(Dwarf_Die *die, struct cu *cu)
{
	struct lexblock *block = tag__alloc(cu, sizeof(*block));

	if (block != NULL) {
		tag__init(&block->ip.tag, cu, die);
		lexblock__init(block, cu, die);
	}

	return block;
}

static void ftype__init(struct ftype *ftype, Dwarf_Die *die, struct cu *cu)
{
#ifndef NDEBUG
	const uint16_t tag = dwarf_tag(die);
	assert(tag == DW_TAG_subprogram || tag == DW_TAG_subroutine_type);
#endif
	tag__init(&ftype->tag, cu, die);
	ftype->byte_size = attr_numeric(die, DW_AT_byte_size);
	INIT_LIST_HEAD(&ftype->parms);
	INIT_LIST_HEAD(&ftype->template_type_params);
	INIT_LIST_HEAD(&ftype->template_value_params);
	ftype->nr_parms	    = 0;
	ftype->unspec_parms = 0;
	ftype->template_parameter_pack = NULL;
}

static struct ftype *ftype__new(Dwarf_Die *die, struct cu *cu)
{
	struct ftype *ftype = tag__alloc(cu, sizeof(*ftype));

	if (ftype != NULL)
		ftype__init(ftype, die, cu);

	return ftype;
}

static bool function__signature_changed(struct function *func, Dwarf_Die *die)
{
	/* The inlined DW_TAG_subprogram typically has the original source type for
	 * abstract origin of a concrete function with address range, inlined subroutine,
	 * or call site.
	 */
	if (func->inlined)
		return false;

	if (!func->abstract_origin)
		return attr_numeric(die, DW_AT_calling_convention) == DW_CC_nocall;

	Dwarf_Attribute attr;
	if (dwarf_attr(die, DW_AT_abstract_origin, &attr)) {
		Dwarf_Die origin;
		if (dwarf_formref_die(&attr, &origin))
			return attr_numeric(&origin, DW_AT_calling_convention) == DW_CC_nocall;
	}

	/* This should not happen */
	return false;
}

static struct function *function__new(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	struct function *func = tag__alloc(cu, sizeof(*func));

	if (func != NULL) {
		ftype__init(&func->proto, die, cu);
		lexblock__init(&func->lexblock, cu, die);
		func->name	      = attr_string(die, DW_AT_name, conf);
		func->linkage_name    = attr_string(die, DW_AT_MIPS_linkage_name, conf);
		func->inlined	      = attr_numeric(die, DW_AT_inline);
		func->declaration     = dwarf_hasattr(die, DW_AT_declaration);
		func->external	      = dwarf_hasattr(die, DW_AT_external);
		func->abstract_origin = dwarf_hasattr(die, DW_AT_abstract_origin);
		tag__set_spec(&func->proto.tag, die, cu);
		func->accessibility   = attr_numeric(die, DW_AT_accessibility);
		func->virtuality      = attr_numeric(die, DW_AT_virtuality);
		INIT_LIST_HEAD(&func->vtable_node);
		INIT_LIST_HEAD(&func->annots);
		INIT_LIST_HEAD(&func->tool_node);
		func->vtable_entry    = -1;
		if (dwarf_hasattr(die, DW_AT_vtable_elem_location))
			func->vtable_entry = attr_offset(die, DW_AT_vtable_elem_location);
		func->cu_total_size_inline_expansions = 0;
		func->cu_total_nr_inline_expansions = 0;
		func->priv = NULL;
	}

	return func;
}

static uint64_t attr_upper_bound(Dwarf_Die *die)
{
	Dwarf_Attribute attr;

	if (dwarf_attr(die, DW_AT_upper_bound, &attr) != NULL) {
		Dwarf_Word num;

		if (dwarf_formudata(&attr, &num) == 0) {
			return (uintmax_t)num + 1;
		}
	} else if (dwarf_attr(die, DW_AT_count, &attr) != NULL) {
		Dwarf_Word num;

		if (dwarf_formudata(&attr, &num) == 0) {
			return (uintmax_t)num;
		}
	}

	return 0;
}

static struct tag *__die__process_tag(Dwarf_Die *die, struct cu *cu,
				      int toplevel, const char *fn, struct conf_load *conf);

#define die__process_tag(die, cu, toplevel, conf_load) \
	__die__process_tag(die, cu, toplevel, __FUNCTION__, conf_load)

static struct tag *die__create_new_tag(Dwarf_Die *die, struct cu *cu)
{
	struct tag *tag = tag__new(die, cu);

	if (tag != NULL) {
		if (dwarf_haschildren(die))
			fprintf(stderr, "%s: %s WITH children!\n", __func__,
				dwarf_tag_name(tag->tag));
	}

	return tag;
}

static struct btf_type_tag_ptr_type *die__create_new_btf_type_tag_ptr_type(Dwarf_Die *die, struct cu *cu)
{
	struct btf_type_tag_ptr_type *tag;

	tag  = tag__alloc(cu, sizeof(struct btf_type_tag_ptr_type));
	if (tag == NULL)
		return NULL;

	tag__init(&tag->tag, cu, die);
	tag->tag.has_btf_type_tag = true;
	INIT_LIST_HEAD(&tag->tags);
	return tag;
}

static struct btf_type_tag_type *die__create_new_btf_type_tag_type(Dwarf_Die *die, struct cu *cu,
								   struct conf_load *conf)
{
	struct btf_type_tag_type *tag;

	tag  = tag__alloc(cu, sizeof(struct btf_type_tag_type));
	if (tag == NULL)
		return NULL;

	tag__init(&tag->tag, cu, die);
	/* Normalize DW_TAG_GNU_annotation to DW_TAG_LLVM_annotation internally */
	tag->tag.tag = DW_TAG_LLVM_annotation;
	tag->value = attr_string(die, DW_AT_const_value, conf);
	return tag;
}

static struct btf_type_tag_ptr_type *die__add_btf_type_tag(struct btf_type_tag_ptr_type *tag,
							    Dwarf_Die *die, Dwarf_Die *adie,
							    struct cu *cu, struct conf_load *conf,
							    bool prepend)
{
	struct btf_type_tag_type *annot;
	uint32_t id;

	if (tag == NULL) {
		tag = die__create_new_btf_type_tag_ptr_type(die, cu);
		if (!tag)
			return NULL;
	}

	annot = die__create_new_btf_type_tag_type(adie, cu, conf);
	if (annot == NULL)
		return NULL;

	if (cu__table_add_tag(cu, &annot->tag, &id) < 0)
		return NULL;

	struct dwarf_tag *dtag = tag__dwarf(&annot->tag);
	dtag->small_id = id;
	cu__hash(cu, &annot->tag);

	/*
	 * Consider:
	 *   struct sample __tag(outer) __tag(inner) *global_ptr;
	 * The BTF chain should describe the pointer as:
	 *   PTR -> TYPE_TAG "inner" -> TYPE_TAG "outer" -> STRUCT "sample"
	 * i.e. the tag nearest the '*' wraps the pointee first.
	 *
	 * LLVM emits the child annotation DIEs in source order (outer, inner),
	 * so we prepend to end up with inner -> outer.
	 *
	 * GCC's DW_AT_GNU_annotation chain is already walked from the outermost
	 * BTF wrapper (inner) towards the pointee, so we preserve that order by
	 * appending.
	 */
	if (prepend)
		list_add(&annot->node, &tag->tags);
	else
		list_add_tail(&annot->node, &tag->tags);
	return tag;
}

static struct tag *die__create_new_pointer_tag(Dwarf_Die *die, struct cu *cu,
					       struct conf_load *conf)
{
	struct btf_type_tag_ptr_type *tag = NULL;
	Dwarf_Die *cdie, child;
	Dwarf_Attribute attr;
	Dwarf_Die annot_die;
	const char *name;

	/* If skipping btf_type_tag encoding, just create a new tag, return */
	if (conf->skip_encoding_btf_type_tag)
		return tag__new(die, cu);

	if (!dwarf_haschildren(die) || dwarf_child(die, &child) != 0)
		goto check_gnu_attr;

	/* Handle LLVM style annotation tags if present */
	cdie = &child;
	do {
		if (!die__tag_is_annotation(cdie))
			continue;

		/* Only check btf_type_tag annotations */
		name = attr_string(cdie, DW_AT_name, conf);
		if (strcmp(name, "btf_type_tag") != 0)
			continue;

		/* LLVM child DIEs are in source order; prepend to reverse. */
		tag = die__add_btf_type_tag(tag, die, cdie, cu, conf, true);
		if (tag == NULL)
			return NULL;
	} while (dwarf_siblingof(cdie, cdie) == 0);

check_gnu_attr:
	if (tag != NULL)
		goto out;

	/* Handle GCC-style DW_AT_GNU_annotation attribute */
	{
		struct dwarf_cu *annot_dcu = cu->priv;
		bool was_alt = annot_dcu->processing_alt;

		while (dwarf_attr(die, DW_AT_GNU_annotation, &attr) != NULL) {
			bool is_alt_annot = (attr.form == DW_FORM_GNU_ref_alt);

			if (dwarf_formref_die(&attr, &annot_die) == NULL)
				break;
			if (dwarf_tag(&annot_die) != DW_TAG_GNU_annotation)
				break;
			name = attr_string(&annot_die, DW_AT_name, conf);
			if (strcmp(name, "btf_type_tag") != 0)
				break;

			/*
			 * Create the base wrapper before entering alt context
			 * so the pointer's type ref stays in the main file's
			 * hash tables.  Then set processing_alt so the
			 * annotation itself is hashed into the alt tables.
			 */
			/* Mark annotation as hit for both cross-file refs
			 * (DW_FORM_GNU_ref_alt) and intra-alt refs when
			 * already in alt context, so annotations aren't
			 * pruned by dwarf_cu__prune_unreferenced_alt_pus */
			if (is_alt_annot || annot_dcu->processing_alt) {
				dwarf_cu__mark_alt_pu_hit(annot_dcu,
							  dwarf_dieoffset(&annot_die));
				if (tag == NULL) {
					tag = die__create_new_btf_type_tag_ptr_type(die, cu);
					if (tag == NULL) {
						annot_dcu->processing_alt = was_alt;
						return NULL;
					}
				}
				annot_dcu->processing_alt = true;
			}

			/* GCC chain is already in BTF order; append to preserve it. */
			tag = die__add_btf_type_tag(tag, die, &annot_die, cu, conf, false);
			if (tag == NULL) {
				annot_dcu->processing_alt = was_alt;
				return NULL;
			}

			die = &annot_die;
		}

		annot_dcu->processing_alt = was_alt;
	}

out:
	return tag ? &tag->tag : tag__new(die, cu);
}

static struct tag *die__create_new_ptr_to_member_type(Dwarf_Die *die,
						      struct cu *cu)
{
	struct ptr_to_member_type *ptr = ptr_to_member_type__new(die, cu);

	return ptr ? &ptr->tag : NULL;
}

static int die__process_class(Dwarf_Die *die,
			      struct type *class, struct cu *cu, struct conf_load *conf);

static struct tag *die__create_new_class(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	Dwarf_Die child;
	struct class *class = class__new(die, cu, conf);

	if (class != NULL &&
	    dwarf_haschildren(die) != 0 &&
	    dwarf_child(die, &child) == 0) {
		if (die__process_class(&child, &class->type, cu, conf) != 0) {
			class__delete(class, cu);
			class = NULL;
		}
	}

	if (class != NULL &&
	    add_gnu_annotation_chain(die, -1, conf, &class->type.namespace.annots) != 0) {
		class__delete(class, cu);
		class = NULL;
	}

	return class ? &class->type.namespace.tag : NULL;
}

static int die__process_namespace(Dwarf_Die *die, struct namespace *namespace,
				  struct cu *cu, struct conf_load *conf);

static struct tag *die__create_new_namespace(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	Dwarf_Die child;
	struct namespace *namespace = namespace__new(die, cu, conf);

	if (namespace != NULL &&
	    dwarf_haschildren(die) != 0 &&
	    dwarf_child(die, &child) == 0) {
		if (die__process_namespace(&child, namespace, cu, conf) != 0) {
			namespace__delete(namespace, cu);
			namespace = NULL;
		}
	}

	return namespace ? &namespace->tag : NULL;
}

static struct tag *die__create_new_union(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	Dwarf_Die child;
	struct type *utype = type__new(die, cu, conf);

	if (utype != NULL &&
	    dwarf_haschildren(die) != 0 &&
	    dwarf_child(die, &child) == 0) {
		if (die__process_class(&child, utype, cu, conf) != 0) {
			type__delete(utype, cu);
			utype = NULL;
		}
	}

	return utype ? &utype->namespace.tag : NULL;
}

static struct tag *die__create_new_base_type(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	struct base_type *base = base_type__new(die, cu, conf);

	if (base == NULL)
		return NULL;

	if (dwarf_haschildren(die))
		fprintf(stderr, "%s: DW_TAG_base_type WITH children!\n",
			__func__);

	return &base->tag;
}

static struct tag *die__create_new_typedef(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	struct type *tdef = type__new(die, cu, conf);

	if (tdef == NULL)
		return NULL;

	if (add_child_llvm_annotations(die, -1, conf, &tdef->namespace.annots)) {
		type__delete(tdef, cu);
		return NULL;
	}

	return &tdef->namespace.tag;
}

static struct tag *die__create_new_array(Dwarf_Die *die, struct cu *cu)
{
	Dwarf_Die child;
	/* "64 dimensions will be enough for everybody." acme, 2006 */
	const uint8_t max_dimensions = 64;
	uint32_t nr_entries[max_dimensions];
	struct array_type *array = array_type__new(die, cu);

	if (array == NULL)
		return NULL;

	if (!dwarf_haschildren(die) || dwarf_child(die, &child) != 0)
		return &array->tag;

	die = &child;
	do {
		if (dwarf_tag(die) == DW_TAG_subrange_type) {
			nr_entries[array->dimensions++] = attr_upper_bound(die);
			if (array->dimensions == max_dimensions) {
				fprintf(stderr, "%s: only %u dimensions are "
						"supported!\n",
					__FUNCTION__, max_dimensions);
				break;
			}
		} else
			cu__tag_not_handled(cu, die);
	} while (dwarf_siblingof(die, die) == 0);

	array->nr_entries = memdup(nr_entries,
				   array->dimensions * sizeof(uint32_t), cu);
	if (array->nr_entries == NULL)
		goto out_free;

	return &array->tag;
out_free:
	tag__free(&array->tag, cu);
	return NULL;
}

static struct tag *die__create_new_string_type(Dwarf_Die *die, struct cu *cu)
{
	struct string_type *string = string_type__new(die, cu);

	if (string == NULL)
		return NULL;

	return &string->tag;
}

static struct tag *die__create_new_parameter(Dwarf_Die *die,
					     struct ftype *ftype,
					     struct lexblock *lexblock,
					     struct inline_expansion *exp,
					     struct cu *cu, struct conf_load *conf,
					     int param_idx)
{
	struct parameter *parm = parameter__new(die, cu, conf, ftype, param_idx,
					       ftype != NULL || exp != NULL);

	if (parm == NULL)
		return NULL;

	if (ftype != NULL) {
		ftype__add_parameter(ftype, parm);
		if (param_idx >= 0) {
			if (add_child_llvm_annotations(die, param_idx, conf, &(tag__function(&ftype->tag)->annots)))
				return NULL;
			if (add_gnu_annotation_chain(die, param_idx, conf, &(tag__function(&ftype->tag)->annots)))
				return NULL;
		}
	} else if (exp == NULL) {
		/*
		 * DW_TAG_formal_parameters on a non DW_TAG_subprogram nor
		 * DW_TAG_subroutine_type tag happens sometimes, likely due to
		 * compiler optimizing away a inline expansion (at least this
		 * was observed in some cases, such as in the Linux kernel
		 * current_kernel_time function circa 2.6.20-rc5), keep it in
		 * the lexblock tag list because it can be referenced as an
		 * DW_AT_abstract_origin in another DW_TAG_formal_parameter.
		*/
		lexblock__add_tag(lexblock, &parm->tag);
	}

	return &parm->tag;
}

static struct tag *die__create_new_label(Dwarf_Die *die,
					 struct lexblock *lexblock,
					 struct cu *cu, struct conf_load *conf)
{
	struct label *label = label__new(die, cu, conf);

	if (label == NULL)
		return NULL;

	if (lexblock != NULL) {
		// asm CUs have labels and they will be in the cu top level tag list
		// See die__process_unit()
		lexblock__add_label(lexblock, label);
	}

	return &label->ip.tag;
}

static struct tag *die__create_new_variable(Dwarf_Die *die, struct cu *cu, struct conf_load *conf, int top_level)
{
	struct variable *var = variable__new(die, cu, conf, top_level);

	if (var == NULL)
		return NULL;

	if (add_child_llvm_annotations(die, -1, conf, &var->annots)) {
		tag__delete(&var->ip.tag, cu);
		return NULL;
	}

	return &var->ip.tag;
}

static struct tag *die__create_new_constant(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	struct constant *constant = constant__new(die, cu, conf);

	if (constant == NULL)
		return NULL;

	return &constant->tag;
}

static struct tag *die__create_new_subroutine_type(Dwarf_Die *die,
						   struct cu *cu, struct conf_load *conf)
{
	Dwarf_Die child;
	struct ftype *ftype = ftype__new(die, cu);
	struct tag *tag;

	if (ftype == NULL)
		return NULL;

	if (!dwarf_haschildren(die) || dwarf_child(die, &child) != 0)
		goto out;

	die = &child;
	do {
		uint32_t id;

		switch (dwarf_tag(die)) {
		case DW_TAG_subrange_type: // ADA stuff
			tag__print_not_supported(die);
			continue;
		case DW_TAG_formal_parameter:
			tag = die__create_new_parameter(die, ftype, NULL, NULL, cu, conf, -1);
			break;
		case DW_TAG_unspecified_parameters:
			ftype->unspec_parms = 1;
			continue;
		default:
			tag = die__process_tag(die, cu, 0, conf);
			if (tag == NULL)
				goto out_delete;

			if (tag == &unsupported_tag) {
				tag__print_not_supported(die);
				continue;
			}

			if (cu__add_tag(cu, tag, &id) < 0)
				goto out_delete_tag;

			goto hash;
		}

		if (tag == NULL)
			goto out_delete;

		if (cu__table_add_tag(cu, tag, &id) < 0)
			goto out_delete_tag;
hash:
		cu__hash(cu, tag);
		struct dwarf_tag *dtag = tag__dwarf(tag);
		dtag->small_id = id;
	} while (dwarf_siblingof(die, die) == 0);
out:
	return &ftype->tag;
out_delete_tag:
	tag__delete(tag, cu);
out_delete:
	ftype__delete(ftype, cu);
	return NULL;
}

static struct tag *die__create_new_function(Dwarf_Die *die, struct cu *cu, struct conf_load *conf);

static struct tag *die__create_new_enumeration(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	Dwarf_Die child;
	struct type *enumeration = type__new(die, cu, conf);

	if (enumeration == NULL)
		return NULL;

	if (enumeration->size == 0)
		enumeration->size = sizeof(int) * 8;
	else
		enumeration->size *= 8;

	if (!dwarf_haschildren(die) || dwarf_child(die, &child) != 0) {
		/* Seen on libQtCore.so.4.3.4.debug,
		 * class QAbstractFileEngineIterator, enum EntryInfoType */
		goto out;
	}

	die = &child;
	do {
		switch (dwarf_tag(die)) {
		case DW_TAG_enumerator: {
			struct enumerator *enumerator = enumerator__new(die, cu, conf);

			if (enumerator == NULL)
				goto out_delete;

			enumeration__add(enumeration, enumerator);
			cu__hash(cu, &enumerator->tag);
		}
			continue;
		case DW_TAG_subprogram: {
			struct tag *tag = die__create_new_function(die, cu, conf);
			uint32_t id;

			if (tag == NULL)
				goto out_delete;

			if (cu__table_add_tag(cu, tag, &id) < 0) {
				tag__delete(tag, cu);
				goto out_delete;
			}

			struct dwarf_tag *dtag = tag__dwarf(tag);
			dtag->small_id = id;
			/* Not counted in enumeration->type.nr_members: it is the
			 * enumerator count (CTF enum vlen, forward-decl heuristic).
			 */
			namespace__add_tag(&enumeration->namespace, tag);
			cu__hash(cu, tag);
			break;
		}
		default:
			cu__tag_not_handled(cu, die);
			continue;
		}
	} while (dwarf_siblingof(die, die) == 0);
out:
	return &enumeration->namespace.tag;
out_delete:
	enumeration__delete(enumeration, cu);
	return NULL;
}

static int die__process_class(Dwarf_Die *die, struct type *class,
			      struct cu *cu, struct conf_load *conf)
{
	const bool is_union = tag__is_union(&class->namespace.tag);
	int member_idx = 0;

	do {
		switch (dwarf_tag(die)) {
#ifdef STB_GNU_UNIQUE
		case DW_TAG_GNU_template_parameter_pack:
			class->template_parameter_pack = template_parameter_pack__new(die, cu, conf);

			if (class->template_parameter_pack == NULL)
				return -ENOMEM;

			continue;
		case DW_TAG_GNU_formal_parameter_pack:
		case DW_TAG_GNU_template_template_param:
#endif
		case DW_TAG_subrange_type: // XXX: ADA stuff, its a type tho, will have other entries referencing it...
			tag__print_not_supported(die);
			continue;
		case DW_TAG_variant_part: {
			struct variant_part *vpart = variant_part__new(die, cu, conf);

			if (vpart == NULL)
				return -ENOMEM;

			/* DWARF permits more than one DW_TAG_variant_part for a structure. */
			type__add_variant_part(class, vpart);
			continue;
		}
		case DW_TAG_template_type_parameter: {
			struct template_type_param *ttparm = template_type_param__new(die, cu, conf);

			if (ttparm == NULL)
				return -ENOMEM;

			type__add_template_type_param(class, ttparm);
			continue;
		}
		case DW_TAG_template_value_parameter: {
			/*
			 * FIXME: probably we'll have to attach this as a list of
			 * template parameters to use at class__fprintf time...
			 *
			 * See:
			 * https://gcc.gnu.org/wiki/TemplateParmsDwarf
			 */
			struct template_value_param *tvparm = template_value_param__new(die, cu, conf);

			if (tvparm == NULL)
				return -ENOMEM;

			type__add_template_value_param(class, tvparm);
			continue;
		}
		case DW_TAG_inheritance:
		case DW_TAG_member: {
			struct class_member *member = class_member__new(die, cu, is_union, conf);

			if (member == NULL)
				return -ENOMEM;

			if (cu__is_c_plus_plus(cu)) {
				uint32_t id;

				if (cu__table_add_tag(cu, &member->tag, &id) < 0) {
					class_member__delete(member, cu);
					return -ENOMEM;
				}

				struct dwarf_tag *dtag = tag__dwarf(&member->tag);
				dtag->small_id = id;
			}

			type__add_member(class, member);
			cu__hash(cu, &member->tag);
			if (add_child_llvm_annotations(die, member_idx, conf, &class->namespace.annots))
				return -ENOMEM;
			if (add_gnu_annotation_chain(die, member_idx, conf, &class->namespace.annots))
				return -ENOMEM;
			member_idx++;
		}
			continue;
		case DW_TAG_LLVM_annotation:
		case DW_TAG_GNU_annotation:
			if (add_tag_annotation(die, -1, conf, &class->namespace.annots))
				return -ENOMEM;
			continue;
		default: {
			struct tag *tag = die__process_tag(die, cu, 0, conf);

			if (tag == NULL)
				return -ENOMEM;

			if (tag == &unsupported_tag) {
				tag__print_not_supported(die);
				continue;
			}

			uint32_t id;

			if (cu__table_add_tag(cu, tag, &id) < 0) {
				tag__delete(tag, cu);
				return -ENOMEM;
			}

			struct dwarf_tag *dtag = tag__dwarf(tag);
			dtag->small_id = id;

			namespace__add_tag(&class->namespace, tag);
			cu__hash(cu, tag);
			if (tag__is_function(tag)) {
				struct function *fself = tag__function(tag);

				if (fself->vtable_entry != -1)
					class__add_vtable_entry(type__class(class), fself);
			}
			continue;
		}
		}
	} while (dwarf_siblingof(die, die) == 0);

	return 0;
}

static int die__process_namespace(Dwarf_Die *die, struct namespace *namespace,
				  struct cu *cu, struct conf_load *conf)
{
	struct tag *tag;
	do {
		tag = die__process_tag(die, cu, 0, conf);
		if (tag == NULL)
			goto out_enomem;

		if (tag == &unsupported_tag) {
			tag__print_not_supported(die);
			continue;
		}

		uint32_t id;
		if (cu__table_add_tag(cu, tag, &id) < 0)
			goto out_delete_tag;

		struct dwarf_tag *dtag = tag__dwarf(tag);
		dtag->small_id = id;

		namespace__add_tag(namespace, tag);
		cu__hash(cu, tag);
	} while (dwarf_siblingof(die, die) == 0);

	return 0;
out_delete_tag:
	tag__delete(tag, cu);
out_enomem:
	return -ENOMEM;
}

static int die__process_function(Dwarf_Die *die, struct ftype *ftype,
				 struct lexblock *lexblock, struct cu *cu, struct conf_load *conf);

static int die__create_new_lexblock(Dwarf_Die *die,
				    struct cu *cu, struct lexblock *father, struct conf_load *conf)
{
	struct lexblock *lexblock = lexblock__new(die, cu);

	if (lexblock != NULL) {
		if (die__process_function(die, NULL, lexblock, cu, conf) != 0)
			goto out_delete;
	}
	if (father != NULL)
		lexblock__add_lexblock(father, lexblock);
	return 0;
out_delete:
	lexblock__delete(lexblock, cu);
	return -ENOMEM;
}

static struct tag *die__create_new_inline_expansion(Dwarf_Die *die,
						    struct lexblock *lexblock,
						    struct cu *cu, struct conf_load *conf);

static int die__process_inline_expansion(Dwarf_Die *die,
					 struct inline_expansion *exp,
					 struct lexblock *lexblock,
					 struct cu *cu, struct conf_load *conf)
{
	Dwarf_Die child;
	struct tag *tag;
	int parm_idx = 0;

	if (!dwarf_haschildren(die) || dwarf_child(die, &child) != 0)
		return 0;

	die = &child;
	do {
		uint32_t id;

		switch (dwarf_tag(die)) {
		case DW_TAG_call_site:
		case DW_TAG_call_site_parameter:
		case DW_TAG_GNU_call_site:
		case DW_TAG_GNU_call_site_parameter:
			/*
			 * Call site tags describe interprocedural call
			 * metadata (callee, parameters, return values).
			 * Useful for debuggers but not for pahole's type
			 * reconstruction.  Silently skip them.
			 */
			continue;
		case DW_TAG_lexical_block:
			if (die__create_new_lexblock(die, cu, lexblock, conf) != 0)
				goto out_enomem;
			continue;
		case DW_TAG_formal_parameter:
			tag = die__create_new_parameter(die, NULL, lexblock, exp,
							cu, conf, parm_idx++);
			break;
		case DW_TAG_inlined_subroutine:
			tag = die__create_new_inline_expansion(die, lexblock, cu, conf);
			break;
		case DW_TAG_label:
			if (conf->ignore_labels)
				continue;
			tag = die__create_new_label(die, lexblock, cu, conf);
			break;
		default:
			tag = die__process_tag(die, cu, 0, conf);
			if (tag == NULL)
				goto out_enomem;

			if (tag == &unsupported_tag) {
				tag__print_not_supported(die);
				continue;
			}

			if (cu__add_tag(cu, tag, &id) < 0)
				goto out_delete_tag;
			goto hash;
		}

		if (tag == NULL)
			goto out_enomem;

		if (cu__table_add_tag(cu, tag, &id) < 0)
			goto out_delete_tag;
		if (tag->tag == DW_TAG_formal_parameter)
			inline_expansion__add_parameter(exp, tag__parameter(tag));
hash:
		cu__hash(cu, tag);
		struct dwarf_tag *dtag = tag__dwarf(tag);
		dtag->small_id = id;
	} while (dwarf_siblingof(die, die) == 0);

	return 0;
out_delete_tag:
	tag__delete(tag, cu);
out_enomem:
	return -ENOMEM;
}

static struct tag *die__create_new_inline_expansion(Dwarf_Die *die,
						    struct lexblock *lexblock,
						    struct cu *cu, struct conf_load *conf)
{
	struct inline_expansion *exp = inline_expansion__new(die, cu, conf);

	if (exp == NULL)
		return NULL;

	if (die__process_inline_expansion(die, exp, lexblock, cu, conf) != 0) {
		tag__delete(&exp->ip.tag, cu);
		return NULL;
	}

	if (lexblock != NULL)
		lexblock__add_inline_expansion(lexblock, exp);
	return &exp->ip.tag;
}

static int die__process_function(Dwarf_Die *die, struct ftype *ftype,
				 struct lexblock *lexblock, struct cu *cu, struct conf_load *conf)
{
	int param_idx = 0;
	Dwarf_Die child;
	struct tag *tag;

	if (!dwarf_haschildren(die) || dwarf_child(die, &child) != 0)
		return 0;

	die = &child;
	do {
		uint32_t id;

		switch (dwarf_tag(die)) {
		case DW_TAG_call_site:
		case DW_TAG_call_site_parameter:
		case DW_TAG_GNU_call_site:
		case DW_TAG_GNU_call_site_parameter:
			/*
			 * Call site tags describe interprocedural call
			 * metadata (callee, parameters, return values).
			 * Useful for debuggers but not for pahole's type
			 * reconstruction.  Silently skip them.
			 */
			continue;
		case DW_TAG_dwarf_procedure:
			/*
			 * Ignore it, just scope expressions, that we have no use for (so far).
			 */
			continue;
#ifdef STB_GNU_UNIQUE
		case DW_TAG_GNU_template_parameter_pack:
			ftype->template_parameter_pack = template_parameter_pack__new(die, cu, conf);

			if (ftype->template_parameter_pack == NULL)
				return -ENOMEM;

			continue;
		case DW_TAG_GNU_formal_parameter_pack:
			ftype->formal_parameter_pack = formal_parameter_pack__new(die, cu, conf);

			if (ftype->formal_parameter_pack == NULL)
				return -ENOMEM;

			continue;
		case DW_TAG_GNU_template_template_param:
#endif
			tag__print_not_supported(die);
			continue;
		case DW_TAG_template_type_parameter: {
			struct template_type_param *ttparm = template_type_param__new(die, cu, conf);

			if (ttparm == NULL)
				return -ENOMEM;

			ftype__add_template_type_param(ftype, ttparm);
			continue;
		}
		case DW_TAG_template_value_parameter: {
			/*
			 * Attached to the ftype's template value param list,
			 * used by class__fprintf for C++ template display.
			 */
			struct template_value_param *tvparm = template_value_param__new(die, cu, conf);

			if (tvparm == NULL)
				return -ENOMEM;

			ftype__add_template_value_param(ftype, tvparm);
			continue;
		}
		case DW_TAG_formal_parameter:
			tag = die__create_new_parameter(die, ftype, lexblock, NULL,
							cu, conf, param_idx++);
			break;
		case DW_TAG_variable:
			tag = die__create_new_variable(die, cu, conf, 0);
			if (tag == NULL)
				goto out_enomem;
			lexblock__add_variable(lexblock, tag__variable(tag));
			break;
		case DW_TAG_unspecified_parameters:
			if (ftype != NULL)
				ftype->unspec_parms = 1;
			continue;
		case DW_TAG_label:
			if (conf->ignore_labels)
				continue;
			tag = die__create_new_label(die, lexblock, cu, conf);
			break;
		case DW_TAG_inlined_subroutine:
			if (conf->ignore_inline_expansions)
				continue;
			tag = die__create_new_inline_expansion(die, lexblock, cu, conf);
			break;
		case DW_TAG_lexical_block:
			// lexblocks can contain types that are then referenced from outside.
			// Thus we can't ignore them without more surgery, i.e. by adding code
			// to just process types inside lexblocks, leave this for later.
			if (die__create_new_lexblock(die, cu, lexblock, conf) != 0)
				goto out_enomem;
			continue;
		case DW_TAG_LLVM_annotation:
		case DW_TAG_GNU_annotation:
			if (add_tag_annotation(die, -1, conf, &(tag__function(&ftype->tag)->annots)))
				goto out_enomem;
			continue;
		default:
			tag = die__process_tag(die, cu, 0, conf);

			if (tag == NULL)
				goto out_enomem;

			if (tag == &unsupported_tag) {
				tag__print_not_supported(die);
				continue;
			}

			if (cu__add_tag(cu, tag, &id) < 0)
				goto out_delete_tag;

			goto hash;
		}

		if (tag == NULL)
			goto out_enomem;

		if (cu__table_add_tag(cu, tag, &id) < 0)
			goto out_delete_tag;
hash:
		cu__hash(cu, tag);
		struct dwarf_tag *dtag = tag__dwarf(tag);
		dtag->small_id = id;
	} while (dwarf_siblingof(die, die) == 0);

	return 0;
out_delete_tag:
	tag__delete(tag, cu);
out_enomem:
	return -ENOMEM;
}

static struct tag *die__create_new_function(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	struct function *function = function__new(die, cu, conf);

	if (function != NULL) {
		/* For clang, we determine if function signature changes via DW_AT_calling_convention
		 * set to DW_CC_nocall.
		 */
		if (cu->producer_clang)
			function->proto.signature_changed = function__signature_changed(function, die);

		if (die__process_function(die, &function->proto, &function->lexblock, cu, conf) != 0) {
			function__delete(function, cu);
			function = NULL;
		}
	}

	if (function != NULL &&
	    add_gnu_annotation_chain(die, -1, conf, &function->annots) != 0) {
		function__delete(function, cu);
		function = NULL;
	}

	return function ? &function->proto.tag : NULL;
}

static struct tag *__die__process_tag(Dwarf_Die *die, struct cu *cu,
				      int top_level, const char *fn, struct conf_load *conf)
{
	struct tag *tag;

	switch (dwarf_tag(die)) {
	case DW_TAG_imported_unit:
		return &unsupported_tag; // Handled in die__process_unit()
	case DW_TAG_array_type:
		tag = die__create_new_array(die, cu);		break;
	case DW_TAG_string_type: // FORTRAN stuff, looks like an array
		tag = die__create_new_string_type(die, cu);	break;
	case DW_TAG_base_type:
		tag = die__create_new_base_type(die, cu, conf);	break;
	case DW_TAG_const_type:
	case DW_TAG_imported_declaration:
	case DW_TAG_imported_module:
	case DW_TAG_reference_type:
	case DW_TAG_restrict_type:
	case DW_TAG_volatile_type:
	case DW_TAG_atomic_type:
		tag = die__create_new_tag(die, cu);		break;
	case DW_TAG_unspecified_type:
		tag = die__create_new_tag(die, cu);		break;
	case DW_TAG_pointer_type:
		tag = die__create_new_pointer_tag(die, cu, conf);	break;
	case DW_TAG_ptr_to_member_type:
		tag = die__create_new_ptr_to_member_type(die, cu); break;
	case DW_TAG_enumeration_type:
		tag = die__create_new_enumeration(die, cu, conf); break;
	case DW_TAG_namespace:
		tag = die__create_new_namespace(die, cu, conf);	break;
	case DW_TAG_class_type:
	case DW_TAG_interface_type:
	case DW_TAG_structure_type:
		tag = die__create_new_class(die, cu, conf);	break;
	case DW_TAG_subprogram:
		tag = die__create_new_function(die, cu, conf);	break;
	case DW_TAG_subroutine_type:
		tag = die__create_new_subroutine_type(die, cu, conf); break;
	case DW_TAG_rvalue_reference_type:
	case DW_TAG_typedef:
		tag = die__create_new_typedef(die, cu, conf);	break;
	case DW_TAG_union_type:
		tag = die__create_new_union(die, cu, conf);	break;
	case DW_TAG_variable:
		tag = die__create_new_variable(die, cu, conf, top_level);	break;
	case DW_TAG_constant: // First seen in a Go CU
		tag = die__create_new_constant(die, cu, conf);	break;
	default:
		__cu__tag_not_handled(cu, die, fn);
		/* fall thru */
	case DW_TAG_dwarf_procedure:
		/*
		 * Ignore it, just scope expressions, that we have no use for (so far).
		 */
		tag = &unsupported_tag;
		break;
	case DW_TAG_GNU_annotation:
		tag = &unsupported_tag;
		break;
	case DW_TAG_label:
		if (conf->ignore_labels)
			tag = &unsupported_tag; // callers will assume conf->ignore_labels is true
		else // We can have labels in asm CUs, no lexblock
			tag = die__create_new_label(die, NULL, cu, conf);
		break;
	}

	if (tag != NULL)
		tag->top_level = top_level;

	return tag;
}

#define MAX_IMPORTED_UNIT_DEPTH 64

static int die__process_unit(Dwarf_Die *die, struct cu *cu, struct conf_load *conf, int import_depth);

static bool dwarf_cu__imported_unit_visited(struct dwarf_cu *dcu, Dwarf_Off offset)
{
	for (uint32_t i = 0; i < dcu->nr_imported_units; i++)
		if (dcu->imported_units[i] == offset)
			return true;
	return false;
}

static int dwarf_cu__mark_imported_unit(struct dwarf_cu *dcu, Dwarf_Off offset)
{
	if (dcu->nr_imported_units == dcu->allocated_imported_units) {
		uint32_t new_size = dcu->allocated_imported_units ? dcu->allocated_imported_units * 2 : 16;
		if (new_size <= dcu->allocated_imported_units)
			return -ENOMEM;
		Dwarf_Off *new_array = realloc(dcu->imported_units, new_size * sizeof(Dwarf_Off));
		if (new_array == NULL)
			return -ENOMEM;
		dcu->imported_units = new_array;
		dcu->allocated_imported_units = new_size;
	}
	dcu->imported_units[dcu->nr_imported_units++] = offset;
	return 0;
}

/*
 * Defensive: dwarf_nextcu iterates monotonically so duplicates
 * should not occur, but guard against it anyway.
 */
static bool dwarf_cu__alt_pu_visited(struct dwarf_cu *dcu, Dwarf_Off offset)
{
	/* Exact start match — reuse the range search since PU starts
	 * are unique and searching for a start offset will land in
	 * the PU whose start == offset (if it exists). */
	struct alt_pu *pu = dwarf_cu__find_alt_pu(dcu, offset);
	return pu && pu->start == offset;
}

static int dwarf_cu__add_alt_pu(struct dwarf_cu *dcu, Dwarf_Off start, Dwarf_Off end)
{
	if (dcu->nr_alt_pus == dcu->allocated_alt_pus) {
		uint32_t new_size = dcu->allocated_alt_pus ? dcu->allocated_alt_pus * 2 : 16;
		if (new_size <= dcu->allocated_alt_pus)
			return -ENOMEM;
		struct alt_pu *new_array = realloc(dcu->alt_pus, new_size * sizeof(*new_array));
		if (new_array == NULL)
			return -ENOMEM;
		dcu->alt_pus = new_array;
		dcu->allocated_alt_pus = new_size;
	}
	dcu->alt_pus[dcu->nr_alt_pus++] = (struct alt_pu){ .start = start, .end = end, .hit = false };
	return 0;
}

/**
 * die__process_imported_unit - process a DW_TAG_imported_unit reference
 *
 * For alt-file imports (DW_FORM_GNU_ref_alt / dwz): marks the partial
 * unit as referenced for pruning.  Alt PUs are pre-processed in bulk
 * by cus__merge_and_process_cu().
 *
 * For same-file imports: processes children inline into the CU's type
 * tables, with dedup to avoid re-processing.
 */
static int die__process_imported_unit(Dwarf_Die *die, struct cu *cu, struct conf_load *conf, int import_depth)
{
	Dwarf_Attribute attr;

	if (dwarf_attr(die, DW_AT_import, &attr) == NULL)
		return 0;

	bool is_alt = (attr.form == DW_FORM_GNU_ref_alt);

	Dwarf_Die imported_die;

	if (dwarf_formref_die(&attr, &imported_die) == NULL)
		return 0;

	if (dwarf_tag(&imported_die) != DW_TAG_partial_unit)
		return 0;

	if (import_depth >= MAX_IMPORTED_UNIT_DEPTH) {
		static bool warned;

		if (!warned) {
			fprintf(stderr,
				"WARNING: DW_TAG_imported_unit nesting too deep (>%d), "
				"some types will not be available.\n",
				MAX_IMPORTED_UNIT_DEPTH);
			warned = true;
		}
		return 0;
	}

	Dwarf_Off offset = dwarf_dieoffset(&imported_die);
	struct dwarf_cu *dcu = cu->priv;

	if (is_alt || dcu->processing_alt) {
		/*
		 * Alt PUs are pre-processed in cus__merge_and_process_cu(),
		 * so just mark this one as referenced for pruning.
		 * Mark hits from both main CU imports (is_alt) and
		 * inter-alt-PU imports (processing_alt) to handle
		 * transitive dependencies between partial units.
		 */
		dwarf_cu__mark_alt_pu_hit(dcu, offset);
		return 0;
	}

	if (dwarf_cu__imported_unit_visited(dcu, offset))
		return 0;

	if (dwarf_cu__mark_imported_unit(dcu, offset))
		return -ENOMEM;

	Dwarf_Die child;

	if (dwarf_child(&imported_die, &child) == 0)
		return die__process_unit(&child, cu, conf, import_depth + 1);

	return 0;
}

static int die__process_unit(Dwarf_Die *die, struct cu *cu, struct conf_load *conf, int import_depth)
{
	do {
		if (dwarf_tag(die) == DW_TAG_imported_unit) {
			int err = die__process_imported_unit(die, cu, conf, import_depth);
			if (err)
				return err;
			continue;
		}

		struct tag *tag = die__process_tag(die, cu, 1, conf);
		if (tag == NULL)
			return -ENOMEM;

		if (tag == &unsupported_tag) {
			/*
			 * DW_TAG_dwarf_procedure: compiler-internal
			 * DWARF expressions, no type info to extract.
			 * DW_TAG_label: skipped via conf->ignore_labels.
			 * DW_TAG_GNU_annotation: handled elsewhere.
			 */
			if (dwarf_tag(die) != DW_TAG_dwarf_procedure &&
			    dwarf_tag(die) != DW_TAG_label &&
			    dwarf_tag(die) != DW_TAG_GNU_annotation)
				tag__print_not_supported(die);
			continue;
		}

		uint32_t id = 0;
		/* There is no BTF representation for unspecified types.
		 * Currently we want such types to be represented as `void`
		 * (and thus skip BTF encoding).
		 *
		 * As BTF encoding is skipped, such types must not be added to type table,
		 * otherwise an ID for a type would be allocated and we would be forced
		 * to put something in BTF at this ID.
		 * Thus avoid `cu__add_tag()` call for such types.
		 *
		 * On the other hand, there might be references to this type from other
		 * tags, so `dwarf_cu__find_tag_by_ref()` must return something.
		 * Thus call `cu__hash()` for such types.
		 *
		 * Note, that small_id of zero would be assigned to unspecified type entry.
		 */
		if (tag->tag != DW_TAG_unspecified_type)
			cu__add_tag(cu, tag, &id);
		cu__hash(cu, tag);
		struct dwarf_tag *dtag = tag__dwarf(tag);
		dtag->small_id = id;
	} while (dwarf_siblingof(die, die) == 0);

	return 0;
}

static int dwarf_cu__add_excluded_cu(struct dwarf_cu *dcu, Dwarf_Off start, Dwarf_Off end)
{
	struct excluded_cu *cus = realloc(dcu->excluded_cus,
					  (dcu->nr_excluded_cus + 1) * sizeof(*cus));

	if (cus == NULL)
		return -ENOMEM;

	cus[dcu->nr_excluded_cus++] = (struct excluded_cu){ .start = start, .end = end };
	dcu->excluded_cus = cus;
	return 0;
}

static bool dwarf_cu__in_excluded_cu(const struct dwarf_cu *dcu, Dwarf_Off offset)
{
	for (uint32_t i = 0; i < dcu->nr_excluded_cus; i++)
		if (offset >= dcu->excluded_cus[i].start && offset < dcu->excluded_cus[i].end)
			return true;
	return false;
}

/*
 * With LTO, LLVM emits a type such as int once, in the first CU that uses it,
 * and other CUs refer to it with DW_FORM_ref_addr. So the CUs kept when merging
 * can refer to types in CUs that early_cu_filter excluded. Load those types
 * when they are looked up, and nothing else from the excluded CUs.
 */
static struct dwarf_tag *dwarf_cu__load_excluded_type(struct dwarf_cu *dcu, Dwarf_Off ref)
{
	struct tag *tag, die_tag = {};
	uint32_t id = 0;
	Dwarf_Die die;

	if (!dwarf_cu__in_excluded_cu(dcu, ref) || dwarf_offdie(dcu->dw, ref, &die) == NULL)
		return NULL;

	/*
	 * A using declaration can name a function, and processing a function
	 * adds its parameters to the CU's tables, so check the tag first.
	 */
	die_tag.tag = dwarf_tag(&die);
	if (!tag__is_tag_type(&die_tag))
		return NULL;

	tag = die__process_tag(&die, dcu->cu, 1, dcu->conf);
	if (tag == NULL || tag == &unsupported_tag)
		return NULL;

	/* As in die__process_unit(). */
	if (tag->tag != DW_TAG_unspecified_type)
		cu__add_tag(dcu->cu, tag, &id);
	cu__hash(dcu->cu, tag);
	tag__dwarf(tag)->small_id = id;
	return tag__dwarf(tag);
}

static void ftype__recode_dwarf_types(struct tag *tag, struct cu *cu);

static int namespace__recode_dwarf_types(struct tag *tag, struct cu *cu)
{
	struct tag *pos;
	struct dwarf_cu *dcu = cu->priv;
	struct namespace *ns = tag__namespace(tag);

	namespace__for_each_tag(ns, pos) {
		struct dwarf_tag *dtype;
		struct dwarf_tag *dpos = tag__dwarf(pos);

		if (tag__has_namespace(pos)) {
			if (namespace__recode_dwarf_types(pos, cu))
				return -1;
			continue;
		}

		switch (pos->tag) {
		case DW_TAG_member: {
			struct class_member *member = tag__class_member(pos);
			/*
			 * We may need to recode the type, possibly creating a
			 * suitably sized new base_type
			 */
			if (member->bitfield_size != 0 && !no_bitfield_type_recode) {
				if (class_member__dwarf_recode_bitfield(member, cu))
					return -1;
				continue;
			}
		}
			break;
		case DW_TAG_subroutine_type:
		case DW_TAG_subprogram:
			ftype__recode_dwarf_types(pos, cu);
			break;
		case DW_TAG_imported_module:
			dtype = dwarf_cu__find_tag_by_ref(dcu, dpos, type);
			goto check_type;
		/* Can be for both types and non types */
		case DW_TAG_imported_declaration:
			dtype = dwarf_cu__find_tag_by_ref(dcu, dpos, type);
			if (dtype != NULL)
				goto next;
			goto find_type;
		}

		if (dpos->type == 0) /* void */
			continue;
find_type:
		dtype = dwarf_cu__find_type_by_ref(dcu, dpos, type);
check_type:
		if (dtype == NULL) {
			tag__print_type_not_found(pos);
			continue;
		}
next:
		pos->type = dtype->small_id;
	}
	return 0;
}

static void type__recode_dwarf_specification(struct tag *tag, struct cu *cu)
{
	struct dwarf_tag *dtype;
	struct type *t = tag__type(tag);
	struct dwarf_tag *dtag = tag__dwarf(tag);

	if (t->namespace.name != 0 || dtag->specification == 0)
		return;

	dtype = dwarf_cu__find_type_by_ref(cu->priv, dtag, specification);
	if (dtype != NULL)
		t->namespace.name = tag__namespace(dtag__tag(dtype))->name;
	else {
		fprintf(stderr,
			"%s: couldn't find name for "
			"class %#llx, specification=%#llx\n", __func__,
			(unsigned long long)dtag->id,
			(unsigned long long)dtag->specification);
	}
}

static void __tag__print_abstract_origin_not_found(struct tag *tag,
						   const char *func, int line)
{
	struct dwarf_tag *dtag = tag__dwarf(tag);
	fprintf(stderr,
		"%s(%d): couldn't find %#llx abstract_origin for %#llx (%s)!\n",
		func, line, (unsigned long long)dtag->abstract_origin,
		(unsigned long long)dtag->id,
		dwarf_tag_name(tag->tag));
}

#define tag__print_abstract_origin_not_found(tag) \
	__tag__print_abstract_origin_not_found(tag, __func__, __LINE__)

static void function__recode_dwarf_name(struct tag *tag, struct cu *cu)
{
	struct function *fn = tag__function(tag);
	struct dwarf_tag *dtag = tag__dwarf(tag);
	struct dwarf_tag *dtype;

	if (fn->name != 0)
		return;
	if (dtag->abstract_origin == 0 && dtag->specification == 0)
		return;

	dtype = dwarf_cu__find_tag_by_ref(cu->priv, dtag, abstract_origin);
	if (dtype == NULL)
		dtype = dwarf_cu__find_tag_by_ref(cu->priv, dtag, specification);
	if (dtype != NULL)
		fn->name = tag__function(dtag__tag(dtype))->name;
	else {
		fprintf(stderr,
			"%s: couldn't find name for function %#llx, abstract_origin=%#llx, specification=%#llx\n",
			__func__,
			(unsigned long long)dtag->id,
			(unsigned long long)dtag->abstract_origin,
			(unsigned long long)dtag->specification);
	}
}

static void parameter__share_state_with_abstract_origin(struct parameter *parm,
							struct parameter *oparm)
{
	if (parm->has_loc)
		oparm->has_loc = parm->has_loc;
	if (parm->has_const_value)
		oparm->has_const_value = parm->has_const_value;
	if (parm->loc_const_value)
		oparm->loc_const_value = parm->loc_const_value;
	if (parm->loc_stack)
		oparm->loc_stack = parm->loc_stack;
	if (parm->loc_reg != PARAMETER_UNKNOWN_REG)
		oparm->loc_reg = parm->loc_reg;
	if (parm->loc_reg2 != PARAMETER_UNKNOWN_REG)
		oparm->loc_reg2 = parm->loc_reg2;
	if (parm->has_const_value || parm->loc_const_value || parm->loc_stack ||
	    parm->loc_reg != PARAMETER_UNKNOWN_REG) {
		oparm->loc_offset = parm->loc_offset;
		oparm->loc_value = parm->loc_value;
		oparm->loc_size = parm->loc_size;
		oparm->loc_deref = parm->loc_deref;
		oparm->loc_addr = parm->loc_addr;
		oparm->loc_signed = parm->loc_signed;
	}
	if (parm->type_byte_size != 0)
		oparm->type_byte_size = parm->type_byte_size;
	if (parm->passed_in_memory)
		oparm->passed_in_memory = parm->passed_in_memory;
	oparm->first_reg_fields |= parm->first_reg_fields;
	oparm->second_reg_fields |= parm->second_reg_fields;
	if (parm->true_sig_member_name && !oparm->true_sig_member_name) {
		oparm->true_sig_member_name = parm->true_sig_member_name;
		oparm->true_sig_type = parm->true_sig_type;
		oparm->true_sig_type_from_types = parm->true_sig_type_from_types;
	}
	if (parm->optimized)
		oparm->optimized = parm->optimized;
	if (parm->unexpected_reg)
		oparm->unexpected_reg = parm->unexpected_reg;
}

static void parameter__recode_dwarf_type(struct parameter *parm, struct cu *cu,
					 struct ftype *ftype)
{
	struct dwarf_cu *dcu = cu->priv;
	struct dwarf_tag *dparm = tag__dwarf(&parm->tag);
	struct dwarf_tag *dtype;

	if (dparm->type == 0) {
		struct parameter *oparm;

		if (dparm->abstract_origin == 0) {
			parm->tag.type = 0;
			return;
		}

		dtype = dwarf_cu__find_tag_by_ref(dcu, dparm, abstract_origin);
		if (dtype == NULL) {
			tag__print_abstract_origin_not_found(&parm->tag);
			return;
		}

		oparm = tag__parameter(dtag__tag(dtype));
		parm->name = oparm->name;
		if (ftype != NULL) {
			if (parm->idx != oparm->idx)
				ftype->reordered_parm = 1;
		} else {
			parm->idx = oparm->idx;
		}
		parm->tag.type = dtag__tag(dtype)->type;
		if (ftype != NULL)
			parameter__share_state_with_abstract_origin(parm, oparm);
		return;
	}

	dtype = dwarf_cu__find_type_by_ref(dcu, dparm, type);
	if (dtype == NULL) {
		tag__print_type_not_found(&parm->tag);
		return;
	}
	parm->tag.type = dtype->small_id;
}

static void ftype__recode_dwarf_types(struct tag *tag, struct cu *cu)
{
	struct ftype *type = tag__ftype(tag);
	struct parameter *pos;

	ftype__for_each_parameter(type, pos)
		parameter__recode_dwarf_type(pos, cu, type);
}

static void inline_expansion__recode_dwarf_types(struct tag *tag, struct cu *cu)
{
	struct dwarf_cu *dcu = cu->priv;
	struct dwarf_tag *dtag = tag__dwarf(tag);
	struct dwarf_tag *dtype;
	struct tag *origin;
	struct tag *pos;
	struct inline_expansion *exp = tag__inline_expansion(tag);

	exp->function = NULL;

	/* The inline expansion's abstract origin is stored as its type ref. */
	dtype = dwarf_cu__find_tag_by_ref(dcu, dtag, type);
	if (dtype == NULL) {
		tag__print_type_not_found(tag);
		tag__check_pruned_alt_ref(dcu, dtag->type, dtag->from_alt.type);
		exp->name = NULL;
		return;
	}

	origin = dtag__tag(dtype);
	if (tag__is_function(origin)) {
		function__recode_dwarf_name(origin, cu);
		exp->function = tag__function(origin);
		exp->name = function__name(exp->function);
	} else
		exp->name = NULL;
	ftype__recode_dwarf_types(origin, cu);
	list_for_each_entry(pos, &exp->parms, node)
		parameter__recode_dwarf_type(tag__parameter(pos), cu, NULL);
	tag->type = dtype->small_id;
}

static struct parameter *ftype__next_parameter(struct ftype *ftype, struct parameter *parm)
{
	if (parm->tag.node.next == &ftype->parms)
		return NULL;
	return list_entry(parm->tag.node.next, struct parameter, tag.node);
}

static int parameter__abi_slots(const struct parameter *parm, const struct cu *cu)
{
	int slots;

	if (!cu->agg_use_two_regs || parm->type_byte_size <= cu->addr_size)
		return 1;

	slots = (parm->type_byte_size + cu->addr_size - 1) / cu->addr_size;
	return slots > 0 ? slots : 1;
}

/*
 * Floating point and vector arguments are allocated from a register bank of
 * their own -- v0-v7 on arm64, xmm0-xmm7 on x86-64 -- so a wide one does not
 * take a general purpose register pair and must not trigger the even-register
 * alignment rule, which applies to the general purpose bank only.
 */
static bool tag__uses_gpr_bank(const struct tag *type, const struct cu *cu)
{
	/* Scalars represented by FP/SIMD registers have their own allocation bank. */
	if (tag__is_base_type(type, cu) && base_type__is_float(tag__base_type(type)))
		return false;

	/* Also exclude vector/SIMD types if dwarves represents them distinctly. */
	if (tag__is_vector(type))
		return false;

	return true;
}

static int parameter__abi_reg_align(const struct parameter *parm, const struct cu *cu)
{
	struct tag *type;

	if (!cu->arg_align_two_regs || parm->type_byte_size <= cu->addr_size)
		return 1;

	type = tag__strip_typedefs_and_modifiers(&parm->tag, cu);
	if (type == NULL || !tag__uses_gpr_bank(type, cu))
		return 1;

	return tag__natural_alignment(type, cu) > cu->addr_size ? 2 : 1;
}

static int parameter__align_reg_idx(const struct parameter *parm, int reg_idx,
				    const struct cu *cu)
{
	int align = parameter__abi_reg_align(parm, cu);

	return (reg_idx + align - 1) & ~(align - 1);
}

static bool parameter__has_piece_info(const struct parameter *parm)
{
	return parm->first_reg_fields || parm->second_reg_fields;
}

static bool parameter__uses_full_aggregate(const struct parameter *parm)
{
	return parm->first_reg_fields && parm->second_reg_fields;
}

static bool ftype__next_parameter_preserves_slots(struct ftype *ftype, struct parameter *parm,
						  int reg_idx, int slots, struct cu *cu)
{
	struct parameter *next = ftype__next_parameter(ftype, parm);
	int next_reg_idx;

	if (!next || next->loc_reg == PARAMETER_UNKNOWN_REG)
		return false;

	next_reg_idx = parameter__align_reg_idx(next, reg_idx + slots, cu);
	return next_reg_idx < cu->nr_register_params &&
	       next->loc_reg == cu->register_params[next_reg_idx];
}

static bool parameter__apply_true_sig_member(struct parameter *parm, struct cu *cu)
{
	struct dwarf_tag tmp = {};
	struct dwarf_tag *dtype;

	if (!parm->true_sig_member_name || parm->true_sig_type == 0)
		return false;

	tmp.type = parm->true_sig_type;
	tmp.from_types_section.type = parm->true_sig_type_from_types;
	dtype = __dwarf_cu__find_type_by_ref(cu->priv, tmp.type, tmp.from_types_section.type,
					     parm->true_sig_type_from_alt);
	if (!dtype)
		return false;

	parm->tag.type = dtype->small_id;
	return true;
}

static bool parameter__reg_in_expected_window(const struct parameter *parm, int reg_idx,
					      int slots, const struct cu *cu)
{
	for (int i = 0; i < slots; i++) {
		int idx = reg_idx + i;

		if (idx >= cu->nr_register_params)
			break;
		if (parm->loc_reg == cu->register_params[idx])
			return true;
	}
	return false;
}

static void function__match_clang_parameter_locations(struct ftype *ftype, struct cu *cu)
{
	struct parameter *pos;
	int reg_idx = 0;

	ftype__for_each_parameter(ftype, pos) {
		int slots = parameter__abi_slots(pos, cu);

		if (pos->passed_in_memory)
			continue;

		reg_idx = parameter__align_reg_idx(pos, reg_idx, cu);
		if (reg_idx >= cu->nr_register_params)
			break;

		if (!pos->loc_deref && pos->loc_reg != PARAMETER_UNKNOWN_REG &&
		    !parameter__reg_in_expected_window(pos, reg_idx, slots, cu))
			pos->unexpected_reg = 1;

		reg_idx += slots;
	}
}

static void function__analyze_parameter_locations(struct function *fn, struct cu *cu,
						  struct conf_load *conf)
{
	struct ftype *ftype = &fn->proto;
	struct parameter *pos;
	bool true_sig_enabled = cu->param_loc_supported && conf->true_signature &&
				ftype->signature_changed;
	bool check_locations = !cu->producer_clang || ftype->signature_changed;
	int reg_idx = 0;

	if (!check_locations) {
		/* Producer is clang and the signature was not changed: match
		 * each parameter against its expected ABI argument register.
		 */
		if (cu->param_loc_supported)
			function__match_clang_parameter_locations(ftype, cu);
		return;
	}

	ftype__for_each_parameter(ftype, pos) {
		bool consumes_register = true;
		bool regs_available;
		int slots = parameter__abi_slots(pos, cu);
		int expected_reg;
		int reg_slots = pos->passed_in_memory ? 1 : slots;

		if (!pos->passed_in_memory)
			reg_idx = parameter__align_reg_idx(pos, reg_idx, cu);

		regs_available = reg_idx < cu->nr_register_params;
		expected_reg = regs_available ? cu->register_params[reg_idx] : -1;

		if (pos->has_loc) {
			if (true_sig_enabled && pos->loc_const_value) {
				pos->optimized = 1;
				consumes_register = false;
				goto next;
			}

			if (!regs_available) {
				consumes_register = false;
				goto next;
			}

			if (true_sig_enabled && pos->loc_stack) {
				if (pos->passed_in_memory)
					consumes_register = false;
				else
					pos->unexpected_reg = 1;
				goto next;
			}

			if (pos->loc_reg == PARAMETER_UNKNOWN_REG) {
				if (true_sig_enabled)
					pos->unexpected_reg = 1;
				else
					pos->optimized = 1;
				goto next;
			}

			if (expected_reg >= 0 && expected_reg != pos->loc_reg) {
				pos->unexpected_reg = 1;
				goto next;
			}

			if (true_sig_enabled && parameter__has_piece_info(pos)) {
				if (parameter__uses_full_aggregate(pos)) {
					reg_idx += slots;
					continue;
				}

				if (ftype__next_parameter_preserves_slots(ftype, pos, reg_idx, slots, cu)) {
					pos->true_sig_member_name = 0;
					reg_idx += slots;
					continue;
				}

				if (parameter__apply_true_sig_member(pos, cu)) {
					reg_idx++;
					continue;
				}
			}
		} else if (pos->has_const_value && !cu->producer_clang) {
			pos->optimized = 1;
		} else if (true_sig_enabled) {
			if (regs_available &&
			    ftype__next_parameter_preserves_slots(ftype, pos, reg_idx, slots, cu)) {
				reg_idx += slots;
				continue;
			}

			pos->optimized = 1;
			consumes_register = false;
		}

next:
		if (consumes_register)
			reg_idx += reg_slots;
	}
}

static void lexblock__recode_dwarf_types(struct lexblock *tag, struct cu *cu)
{
	struct tag *pos;
	struct dwarf_cu *dcu = cu->priv;

	list_for_each_entry(pos, &tag->tags, node) {
		struct dwarf_tag *dpos = tag__dwarf(pos);
		struct dwarf_tag *dtype;

		switch (pos->tag) {
		case DW_TAG_lexical_block:
			lexblock__recode_dwarf_types(tag__lexblock(pos), cu);
			continue;
		case DW_TAG_inlined_subroutine:
			inline_expansion__recode_dwarf_types(pos, cu);
			continue;

		case DW_TAG_formal_parameter:
			if (dpos->type != 0)
				break;

			struct parameter *fp = tag__parameter(pos);
			dtype = dwarf_cu__find_tag_by_ref(dcu, dpos, abstract_origin);
			if (dtype == NULL) {
				tag__print_abstract_origin_not_found(pos);
				continue;
			}
			fp->name = tag__parameter(dtag__tag(dtype))->name;
			pos->type = dtag__tag(dtype)->type;
			continue;

		case DW_TAG_variable:
			if (dpos->type != 0)
				break;

			struct variable *var = tag__variable(pos);

			if (dpos->abstract_origin == 0) {
				/*
				 * DW_TAG_variable completely empty was
				 * found on libQtGui.so.4.3.4.debug
				 * <3><d6ea1>: Abbrev Number: 164 (DW_TAG_variable)
				 */
				continue;
			}

			dtype = dwarf_cu__find_tag_by_ref(dcu, dpos, abstract_origin);
			if (dtype == NULL) {
				tag__print_abstract_origin_not_found(pos);
				continue;
			}
			var->name = tag__variable(dtag__tag(dtype))->name;
			pos->type = dtag__tag(dtype)->type;
			continue;

		case DW_TAG_label: {
			struct label *l = tag__label(pos);

			if (dpos->abstract_origin == 0)
				continue;

			dtype = dwarf_cu__find_tag_by_ref(dcu, dpos, abstract_origin);
			if (dtype != NULL)
				l->name = tag__label(dtag__tag(dtype))->name;
			else
				tag__print_abstract_origin_not_found(pos);
		}
			continue;
		}

		dtype = dwarf_cu__find_type_by_ref(dcu, dpos, type);
		if (dtype == NULL) {
			tag__print_type_not_found(pos);
			tag__check_pruned_alt_ref(dcu, dpos->type, dpos->from_alt.type);
			continue;
		}
		pos->type = dtype->small_id;
	}
}

static void dwarf_cu__recode_btf_type_tag_ptr(struct btf_type_tag_ptr_type *tag,
					      uint32_t pointee_type)
{
	struct btf_type_tag_type *annot;
	struct dwarf_tag *annot_dtag;
	struct tag *prev_tag;

	/* Given source like
	 *   int tag1 tag2 tag3 *p;
	 * the tag->tags contains tag3 -> tag2 -> tag1, the final type chain looks like:
	 *   pointer -> tag3 -> tag2 -> tag1 -> pointee
	 *
	 * Basically it means
	 *   - '*' applies to "int tag1 tag2 tag3"
	 *   - tag3 applies to "int tag1 tag2"
	 *   - tag2 applies to "int tag1"
	 *   - tag1 applies to "int"
	 *
	 * This also makes final source code (format c) easier as we can do
	 *   emit for "tag3 -> tag2 -> tag1 -> int"
	 *   emit '*'
	 *
	 * For 'tag3 -> tag2 -> tag1 -> int":
	 *   emit for "tag2 -> tag1 -> int"
	 *   emit tag3
	 *
	 * Eventually we can get the source code like
	 *   int tag1 tag2 tag3 *p;
	 * and this matches the user/kernel code.
	 */
	prev_tag = &tag->tag;
	list_for_each_entry(annot, &tag->tags, node) {
		annot_dtag = tag__dwarf(&annot->tag);
		prev_tag->type = annot_dtag->small_id;
		prev_tag = &annot->tag;
	}
	prev_tag->type = pointee_type;
}

static int tag__recode_dwarf_type(struct tag *tag, struct cu *cu)
{
	struct dwarf_tag *dtag = tag__dwarf(tag);
	struct dwarf_tag *dtype;

	/* Check if this is an already recoded bitfield */
	if (dtag == NULL)
		return 0;

	if (tag__is_type(tag))
		type__recode_dwarf_specification(tag, cu);

	if (tag__has_namespace(tag))
		return namespace__recode_dwarf_types(tag, cu);

	switch (tag->tag) {
	case DW_TAG_subprogram: {
		struct function *fn = tag__function(tag);

		if (fn->name == 0)  {
			if (dtag->abstract_origin == 0 &&
			    dtag->specification == 0) {
				/*
				 * Found on libQtGui.so.4.3.4.debug
				 *  <3><1423de>: Abbrev Number: 209 (DW_TAG_subprogram)
				 *      <1423e0>   DW_AT_declaration : 1
				 */
				return 0;
			}
			function__recode_dwarf_name(tag, cu);
		}
		lexblock__recode_dwarf_types(&fn->lexblock, cu);
	}
		/* Fall thru */
	case DW_TAG_subroutine_type:
		ftype__recode_dwarf_types(tag, cu);
		/* Fall thru, for the function return type */
		break;

	case DW_TAG_lexical_block:
		lexblock__recode_dwarf_types(tag__lexblock(tag), cu);
		return 0;

	case DW_TAG_ptr_to_member_type: {
		struct ptr_to_member_type *pt = tag__ptr_to_member_type(tag);

		dtype = dwarf_cu__find_type_by_ref(cu->priv, dtag, containing_type);
		if (dtype != NULL)
			pt->containing_type = dtype->small_id;
		else {
			fprintf(stderr,
				"%s: couldn't find type for "
				"containing_type %#llx, containing_type=%#llx\n",
				__func__,
				(unsigned long long)dtag->id,
				(unsigned long long)dtag->containing_type);
		}
	}
		break;

	case DW_TAG_namespace:
		return namespace__recode_dwarf_types(tag, cu);
	case DW_TAG_inlined_subroutine:
		inline_expansion__recode_dwarf_types(tag, cu);
		return 0;
	case DW_TAG_imported_module:
		dtype = dwarf_cu__find_tag_by_ref(cu->priv, dtag, type);
		goto check_type;
	/* Can be for both types and non types */
	case DW_TAG_imported_declaration:
		dtype = dwarf_cu__find_tag_by_ref(cu->priv, dtag, type);
		if (dtype != NULL)
			goto out;
		goto find_type;
	case DW_TAG_variable: {
		struct variable *var = tag__variable(tag);

		if (var->has_specification) {
			if (dtag->specification) {
				dtype = dwarf_cu__find_tag_by_ref(cu->priv, dtag, specification);
				if (dtype)
					var->spec = tag__variable(dtag__tag(dtype));
			}
		}
	}

	}

	if (dtag->type == 0) {
		if (tag->tag != DW_TAG_pointer_type || !tag->has_btf_type_tag)
			tag->type = 0; /* void */
		else
			dwarf_cu__recode_btf_type_tag_ptr(tag__btf_type_tag_ptr(tag), 0);
		return 0;
	}

find_type:
	dtype = dwarf_cu__find_type_by_ref(cu->priv, dtag, type);
check_type:
	if (dtype == NULL) {
		tag__print_type_not_found(tag);
		tag__check_pruned_alt_ref(cu->priv, dtag->type, dtag->from_alt.type);
		return 0;
	}
out:
	if (tag->tag != DW_TAG_pointer_type || !tag->has_btf_type_tag)
		tag->type = dtype->small_id;
	else
		dwarf_cu__recode_btf_type_tag_ptr(tag__btf_type_tag_ptr(tag), dtype->small_id);

	return 0;
}

static bool param__is_struct(struct cu *cu, struct tag *tag)
{
	struct tag *type = cu__type(cu, tag->type);

	if (!type)
		return false;

	switch (type->tag) {
	case DW_TAG_structure_type:
		return true;
	case DW_TAG_const_type:
	case DW_TAG_typedef:
		/* handle "typedef struct", const parameter */
		return param__is_struct(cu, type);
	default:
		return false;
	}
}

static int cu__resolve_func_ret_types_optimized(struct cu *cu, struct conf_load *conf)
{
	struct ptr_table *pt = &cu->functions_table;
	uint32_t i;

	for (i = 0; i < pt->nr_entries; ++i) {
		struct tag *tag = pt->entries[i];
		struct parameter *pos;
		struct function *fn;
		bool has_unexpected_reg = false, has_struct_param = false;

		if (tag == NULL)
			continue;

		fn = tag__function(tag);
		/* Abstract inline subprograms describe source signatures; their
		 * concrete locations belong to DW_TAG_inlined_subroutine children.
		 */
		if (!function__inlined(fn)) {
			function__analyze_parameter_locations(fn, cu, conf);

			/* Mark functions with optimized or location-less parameters, and
			 * flag unexpected registers unless a struct parameter explains
			 * the multi-register ABI representation.
			 */
			ftype__for_each_parameter(&fn->proto, pos) {
				if (pos->optimized || !pos->has_loc)
					fn->proto.optimized_parms = 1;

				if (pos->unexpected_reg)
					has_unexpected_reg = true;
			}
			if (has_unexpected_reg) {
				ftype__for_each_parameter(&fn->proto, pos) {
					has_struct_param = param__is_struct(cu, &pos->tag);
					if (has_struct_param)
						break;
				}
				if (!has_struct_param)
					fn->proto.unexpected_reg = 1;
			}
		}

		if (tag == NULL || tag->type != 0)
			continue;

		if (!fn->abstract_origin)
			continue;

		struct dwarf_tag *dtag = tag__dwarf(tag);
		struct dwarf_tag *dfunc;
		dfunc = dwarf_cu__find_tag_by_ref(cu->priv, dtag, abstract_origin);
		if (dfunc == NULL) {
			tag__print_abstract_origin_not_found(tag);
			return -1;
		}

		tag->type = dtag__tag(dfunc)->type;
	}
	return 0;
}

static int cu__recode_dwarf_types_table(struct cu *cu,
					struct ptr_table *pt,
					uint32_t *i)
{
	for (; *i < pt->nr_entries; ++*i) {
		struct tag *tag = pt->entries[*i];

		if (tag != NULL) /* void, see cu__new */
			if (tag__recode_dwarf_type(tag, cu))
				return -1;
	}

	return 0;
}

static int cu__recode_dwarf_types(struct cu *cu)
{
	uint32_t types = 1, tags = 0, functions = 0;

	/* Recoding can add tags, see dwarf_cu__load_excluded_type(). */
	do {
		if (cu__recode_dwarf_types_table(cu, &cu->types_table, &types) ||
		    cu__recode_dwarf_types_table(cu, &cu->tags_table, &tags) ||
		    cu__recode_dwarf_types_table(cu, &cu->functions_table, &functions))
			return -1;
	} while (types < cu->types_table.nr_entries || tags < cu->tags_table.nr_entries);
	return 0;
}

static const char *dwarf_tag__decl_file(const struct tag *tag,
					const struct cu *cu)
{
	struct dwarf_tag *dtag = tag__dwarf(tag);
	return cu->extra_dbg_info ? dtag->decl_file : NULL;
}

static uint32_t dwarf_tag__decl_line(const struct tag *tag,
				     const struct cu *cu)
{
	struct dwarf_tag *dtag = tag__dwarf(tag);
	return cu->extra_dbg_info ? dtag->decl_line : 0;
}

static unsigned long long dwarf_tag__orig_id(const struct tag *tag,
					       const struct cu *cu)
{
	struct dwarf_tag *dtag = tag__dwarf(tag);
	return cu->extra_dbg_info ? dtag->id : 0;
}

static bool attr_producer_clang(Dwarf_Die *die)
{
	const char *producer;

	producer = attr_string(die, DW_AT_producer, NULL);
	if (!producer)
		return false;

	return !!strstr(producer, "clang");
}

struct debug_fmt_ops dwarf__ops;

static int die__process(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	Dwarf_Die child;
	const uint16_t tag = dwarf_tag(die);

	if (tag == DW_TAG_skeleton_unit) {
		static bool warned;

		if (!warned) {
			fprintf(stderr, "WARNING: DW_TAG_skeleton_unit used, please look for a .dwo file and use it instead.\n"
					"         A future version of pahole will support do this automagically.\n");
			warned = true;
		}
		return 0; // so that other units can be processed
	}

	if (tag == DW_TAG_partial_unit)
		return 0; // Processed inline when reached via DW_TAG_imported_unit

	if (tag != DW_TAG_compile_unit && tag != DW_TAG_type_unit) {
		fprintf(stderr, "%s: DW_TAG_compile_unit, DW_TAG_type_unit, DW_TAG_partial_unit or DW_TAG_skeleton_unit expected got %s (0x%x) @ %llx!\n",
			__FUNCTION__, dwarf_tag_name(tag), tag, (unsigned long long)dwarf_dieoffset(die));
		return -EINVAL;
	}

	cu->language = attr_numeric(die, DW_AT_language);
	cu->producer_clang = attr_producer_clang(die);

	if (conf->early_cu_filter)
		cu = conf->early_cu_filter(cu);

	/*
	 * If we filtered this CU out, we still want to keep iterating, but
	 * there's no need to walk the rest of the CU info.
	 */
	if (cu == NULL)
		return DWARF_CB_OK;

	if (dwarf_child(die, &child) == 0) {
		int err = die__process_unit(&child, cu, conf, 0);
		if (err)
			return err;
	}

	if (dwarf_siblingof(die, die) == 0)
		fprintf(stderr, "%s: got %s unexpected tag after "
				"DW_TAG_compile_unit!\n",
			__FUNCTION__, dwarf_tag_name(tag));

	return 0;
}

static int die__process_and_recode(Dwarf_Die *die, struct cu *cu, struct conf_load *conf)
{
	int ret = die__process(die, cu, conf);
	if (ret != 0)
		return ret;
	ret = cu__recode_dwarf_types(cu);
	if (ret != 0)
		return ret;

	return cu__resolve_func_ret_types_optimized(cu, conf);
}

static int class_member__cache_byte_size(struct tag *tag, struct cu *cu,
					 void *cookie)
{
	struct class_member *member = tag__class_member(tag);
	struct conf_load *conf_load = cookie;

	if (tag__is_class_member(tag)) {
		if (member->is_static)
			return 0;
	} else if (tag->tag != DW_TAG_inheritance) {
		return 0;
	}

	if (member->bitfield_size == 0) {
		member->byte_size = tag__size(tag, cu);
		member->bit_size = member->byte_size * 8;
		return 0;
	}

	/*
	 * Try to figure out byte size, if it's not directly provided in DWARF
	 */
	if (member->byte_size == 0) {
		struct tag *type = tag__strip_typedefs_and_modifiers(&member->tag, cu);
		member->byte_size = tag__size(type, cu);
		if (member->byte_size == 0) {
			int bit_size;
			if (tag__is_enumeration(type)) {
				bit_size = tag__type(type)->size;
			} else {
				struct base_type *bt = tag__base_type(type);
				bit_size = bt->bit_size ? bt->bit_size : base_type__name_to_size(bt, cu);
			}
			member->byte_size = (bit_size + 7) / 8 * 8;
		}
	}
	member->bit_size = member->byte_size * 8;

	/*
	 * XXX: after all the attempts to determine byte size, we might still
	 * be unsuccessful, because base_type__name_to_size doesn't know about
	 * the base_type name, so one has to add there when such base_type
	 * isn't found. pahole will put zero on the struct output so it should
	 * be easy to spot the name when such unlikely thing happens.
	 */
	if (member->byte_size == 0) {
		member->bitfield_offset = 0;
		return 0;
	}

	if (!member->has_bit_offset) {
		/*
		 * For little-endian architectures, DWARF data emitted by gcc/clang
		 * specifies bitfield offset as an offset from the highest-order bit
		 * of an underlying integral type (e.g., int) to a highest-order bit
		 * of a bitfield. E.g., for bitfield taking first 5 bits of int-backed
		 * bitfield, bit offset will be 27 (sizeof(int) - 0 offset - 5 bit
		 * size), which is very counter-intuitive and isn't a natural
		 * extension of byte offset, which on little-endian points to
		 * lowest-order byte. So here we re-adjust bitfield offset to be an
		 * offset from lowest-order bit of underlying integral type to
		 * a lowest-order bit of a bitfield. This makes bitfield offset
		 * a natural extension of byte offset for bitfields and is uniform
		 * with how big-endian bit offsets work.
		 */
		if (cu->little_endian)
			member->bitfield_offset = member->bit_size - member->bitfield_offset - member->bitfield_size;

		member->bit_offset = member->byte_offset * 8 + member->bitfield_offset;
	} else {
		// DWARF5 has DW_AT_data_bit_offset, offset in bits from the
		// start of the container type (struct, class, etc).
		member->byte_offset = member->bit_offset / 8;
		member->bitfield_offset = member->bit_offset - member->byte_offset * 8;
	}

	/* make sure bitfield offset is non-negative */
	if (member->bitfield_offset < 0) {
		member->bitfield_offset += member->bit_size;
		member->byte_offset -= member->byte_size;
		member->bit_offset = member->byte_offset * 8 + member->bitfield_offset;
	}
	/* align on underlying base type natural alignment boundary */
	member->bitfield_offset += (member->byte_offset % member->byte_size) * 8;
	member->byte_offset = member->bit_offset / member->bit_size * member->bit_size / 8;
	if ((uint32_t)member->bitfield_offset >= member->bit_size) {
		member->bitfield_offset -= member->bit_size;
		member->byte_offset += member->byte_size;
	}

	/* A "silly" bitfield uses all bits of its underlying type
	 * (e.g. unsigned char val:8).  Convert it to a plain field,
	 * but only when byte-aligned — in packed structs a full-size
	 * bitfield can start at a non-zero bit offset. */
	if (conf_load && conf_load->fixup_silly_bitfields &&
	    member->byte_size * 8 == member->bitfield_size &&
	    member->bitfield_offset == 0) {
		member->bitfield_size = 0;
	}

	return 0;
}

static bool cu__language_reorders_offsets(const struct cu *cu)
{
	return cu->language == DW_LANG_Rust;
}

static int type__sort_by_offset(struct tag *tag, struct cu *cu, void *cookie __maybe_unused)
{
	if (!tag__is_type(tag))
		return 0;

	struct type *type = tag__type(tag);
	struct class_member *current_member;

	// There may be more than DW_TAG_members entries in the type tags, so do a simple
	// bubble sort for now, so that the other non tags stay where they are.
restart:
	type__for_each_data_member(type, current_member) {
		if (list_is_last(&current_member->tag.node, &type->namespace.tags))
		       break;

		struct class_member *next_member = list_entry(current_member->tag.node.next, typeof(*current_member), tag.node);

		if (current_member->byte_offset <= next_member->byte_offset)
			continue;

		list_del(&current_member->tag.node);
		list_add(&current_member->tag.node, &next_member->tag.node);
		goto restart;
	}

	return 0;
}

static void cu__sort_types_by_offset(struct cu *cu, struct conf_load *conf)
{
	cu__for_all_tags(cu, type__sort_by_offset, conf);
}

static void cu__finalize(struct cu *cu, struct cus *cus, struct conf_load *conf)
{
	cu__for_all_tags(cu, class_member__cache_byte_size, conf);

	if (cu__language_reorders_offsets(cu))
		cu__sort_types_by_offset(cu, conf);
}

static int cus__steal_now(struct cus *cus, struct cu *cu, struct conf_load *conf)
{
	if (!conf || !conf->steal)
		return 0;

	int lsk = conf->steal(cu, conf);
	switch (lsk) {
	case LSK__DELETE:
		cus__remove(cus, cu);
		cu__delete(cu);
		break;
	case LSK__STOP_LOADING:
		break;
	case LSK__KEEPIT:
		break;
	case LSK__ABORT:
		break;
	}
	return lsk;
}

static int cu__set_common(struct cu *cu, struct conf_load *conf,
			  Dwfl_Module *mod, Elf *elf)
{
	cu->uses_global_strings = true;
	cu->elf = elf;
	cu->dwfl = mod;
	cu->extra_dbg_info = conf ? conf->extra_dbg_info : 0;
	cu->has_addr_info = conf ? conf->get_addr_info : 0;

	GElf_Ehdr ehdr;
	if (gelf_getehdr(elf, &ehdr) == NULL)
		return DWARF_CB_ABORT;

	cu->little_endian = ehdr.e_ident[EI_DATA] == ELFDATA2LSB;
	cu->nr_register_params = arch__nr_register_params(&ehdr);
	cu->agg_use_two_regs = arch__agg_use_two_regs(&ehdr);
	cu->arg_align_two_regs = arch__arg_align_two_regs(&ehdr);
	cu->param_loc_supported = arch__param_loc_supported(&ehdr);
	arch__set_register_params(&ehdr, cu);
	return 0;
}

static int __cus__load_debug_types(struct cus *cus, struct conf_load *conf, Dwfl_Module *mod, Dwarf *dw, Elf *elf,
				   const char *filename, const unsigned char *build_id,
				   int build_id_len, struct cu **cup, struct dwarf_cu **dcup)
{
	Dwarf_Off off = 0, noff, type_off;
	size_t cuhl;
	uint8_t pointer_size, offset_size;
	uint64_t signature;

	*cup = NULL;
	*dcup = NULL;

	while (dwarf_next_unit(dw, off, &noff, &cuhl, NULL, NULL, &pointer_size,
			       &offset_size, &signature, &type_off)
		== 0) {

		if (*cup == NULL) {
			struct cu *cu;
			struct dwarf_cu *dcu;

			cu = cu__new("", pointer_size, build_id,
				     build_id_len, filename, conf->use_obstack);
			if (cu == NULL ||
			    cu__set_common(cu, conf, mod, elf) != 0) {
				cu__delete(cu);
				return DWARF_CB_ABORT;
			}

			dcu = dwarf_cu__new(cu);
			if (dcu == NULL) {
				cu__delete(cu);
				return DWARF_CB_ABORT;
			}
			/* Funny hack.  */
			dcu->type_unit = dcu;
			cu->priv = dcu;
			cu->dfops = &dwarf__ops;

			*cup = cu;
			*dcup = dcu;
			cus__add(cus, cu);
		}

		Dwarf_Die die_mem;
		Dwarf_Die *cu_die = dwarf_offdie_types(dw, off + cuhl,
						       &die_mem);

		if (die__process(cu_die, *cup, conf) != 0)
			return DWARF_CB_ABORT;

		off = noff;
	}

	if (*cup != NULL && cu__recode_dwarf_types(*cup) != 0)
		return DWARF_CB_ABORT;

	return 0;
}

/* Match the define in linux:include/linux/elfnote-lto.h */
#define LINUX_ELFNOTE_LTO_INFO		0x101

/* Decide whether the CUs in this file must be merged into a single
 * CU.  Two conditions require it:
 *
 *  - LTO-produced binaries carry a Linux ELF note (LINUX_ELFNOTE_LTO_INFO)
 *    saying so;
 *  - any DW_FORM_ref_addr attribute means CUs reference each other by
 *    absolute offset and cannot be processed independently.
 *
 * While scanning the abbreviations, also record whether the file uses
 * DW_FORM_GNU_ref_alt, so cus__load_module() can warn once per file
 * when the dwz alternate debug file is missing.  */
static bool cus__merging_cu(Dwarf *dw, Elf *elf, bool *uses_alt_refs)
{
	bool merging_cu = false;

	*uses_alt_refs = false;

	Elf_Scn *section = NULL;
	while ((section = elf_nextscn(elf, section)) != 0) {
		GElf_Shdr header;
		if (!gelf_getshdr(section, &header))
			continue;

		if (header.sh_type != SHT_NOTE)
			continue;

		Elf_Data *data = NULL;
		while ((data = elf_getdata(section, data)) != 0) {
			size_t name_off, desc_off, offset = 0;
			GElf_Nhdr hdr;
			while ((offset = gelf_getnote(data, offset, &hdr, &name_off, &desc_off)) != 0) {
				if (hdr.n_type != LINUX_ELFNOTE_LTO_INFO)
					continue;

				/* owner is Linux */
				if (strcmp((char *)data->d_buf + name_off, "Linux") != 0)
					continue;

				if (*(int *)(data->d_buf + desc_off) != 0)
					merging_cu = true;
			}
		}
	}

	Dwarf_Off off = 0, noff;
	size_t cuhl;

	while (dwarf_nextcu (dw, off, &noff, &cuhl, NULL, NULL, NULL) == 0) {
		Dwarf_Die die_mem;
		Dwarf_Die *cu_die = dwarf_offdie(dw, off + cuhl, &die_mem);

		if (cu_die == NULL)
			break;

		Dwarf_Off offset = 0;
		while (true) {
			size_t length;
			Dwarf_Abbrev *abbrev = dwarf_getabbrev (cu_die, offset, &length);
			if (abbrev == NULL || abbrev == DWARF_END_ABBREV)
				break;

			size_t attrcnt;
			if (dwarf_getattrcnt (abbrev, &attrcnt) != 0)
				goto next_abbrev;

			unsigned int attr_num, attr_form;
			Dwarf_Off aboffset;
			size_t j;
			for (j = 0; j < attrcnt; ++j) {
				if (dwarf_getabbrevattr (abbrev, j, &attr_num, &attr_form,
							 &aboffset))
					continue;
				if (attr_form == DW_FORM_ref_addr)
					merging_cu = true;
				else if (attr_form == DW_FORM_GNU_ref_alt)
					*uses_alt_refs = true;
			}
next_abbrev:

			offset += length;
		}

		off = noff;
	}

	return merging_cu;
}

struct dwarf_cus {
	struct cus	    *cus;
	struct conf_load    *conf;
	Dwfl_Module	    *mod;
	Dwarf		    *dw;
	Elf		    *elf;
	const char	    *filename;
	Dwarf_Off	    off;
	const unsigned char *build_id;
	int		    build_id_len;
	int		    error;
	int		    lsk_status;
	struct dwarf_cu	    *type_dcu;
	uint32_t	nr_cus_created;
};

/* Multithreading is implemented using a job/worker model.
 * cus_processing_queue represents a collection of jobs to be
 * completed by workers.
 * dwarf_loader__worker_thread is the worker loop, taking jobs from
 * the queue, executing them and re-enqueuing new jobs as necessary.
 * Implementation of this queue ensures two constraints:
 *   * JOB_STEAL jobs for a CU are executed in the order of cu->id, as
 *     a consequence JOB_STEAL jobs always run one at a time.
 *   * Initial number of JOB_DECODE jobs in the queue is effectively a
 *     limit on how many decoded CUs can be held in memory.
 *     See dwarf_loader__decoded_cus_limit()
 */
static struct {
	pthread_mutex_t mutex;
	pthread_cond_t job_added;
	/* next_cu_id determines the next CU ready to be stealed
	 * This enforces the order of CU stealing.
	 */
	uint32_t next_cu_id;
	struct list_head jobs;
	bool abort;
} cus_processing_queue;

enum job_type {
	JOB_NONE = 0,
	JOB_DECODE = 1,
	JOB_STEAL = 2,
};

struct cu_processing_job {
	struct list_head node;
	enum job_type type;
	struct cu *cu; /* for JOB_STEAL */
};

static void cus_queue__init(void)
{
	pthread_mutex_init(&cus_processing_queue.mutex, NULL);
	pthread_cond_init(&cus_processing_queue.job_added, NULL);
	INIT_LIST_HEAD(&cus_processing_queue.jobs);
	cus_processing_queue.next_cu_id = 0;
	cus_processing_queue.abort = false;
}

static void cus_queue__destroy(void)
{
	pthread_mutex_destroy(&cus_processing_queue.mutex);
	pthread_cond_destroy(&cus_processing_queue.job_added);
}

static inline void cus_queue__inc_next_cu_id(void)
{
	pthread_mutex_lock(&cus_processing_queue.mutex);
	cus_processing_queue.next_cu_id++;
	pthread_mutex_unlock(&cus_processing_queue.mutex);
}

static struct cu_processing_job *cus_queue__try_dequeue(void)
{
	struct cu_processing_job *job, *dequeued_job = NULL;
	struct list_head *pos, *tmp;

	list_for_each_safe(pos, tmp, &cus_processing_queue.jobs) {
		job = list_entry(pos, struct cu_processing_job, node);
		if (job->type == JOB_STEAL && job->cu->id == cus_processing_queue.next_cu_id) {
			dequeued_job = job;
			break;
		}
		if (job->type == JOB_DECODE) {
			/* all JOB_STEALs are added to the head, so no viable JOB_STEAL available */
			dequeued_job = job;
			break;
		}
	}

	/* No jobs or only steals out of order */
	if (!dequeued_job)
		return NULL;

	list_del(&dequeued_job->node);

	return dequeued_job;
}

static struct cu_processing_job *cus_queue__enqdeq_job(struct cu_processing_job *job)
{
	pthread_mutex_lock(&cus_processing_queue.mutex);
	if (job) {
		/* JOB_STEAL have higher priority, add them to the head so
		 * they can be found faster
		 */
		if (job->type == JOB_STEAL)
			list_add(&job->node, &cus_processing_queue.jobs);
		else
			list_add_tail(&job->node, &cus_processing_queue.jobs);
		pthread_cond_signal(&cus_processing_queue.job_added);
	}
	for (;;) {
		bool abort = __atomic_load_n(&cus_processing_queue.abort, __ATOMIC_SEQ_CST);
		job = cus_queue__try_dequeue();
		if (job || abort)
			break;
		/* No jobs or only steals out of order */
		pthread_cond_wait(&cus_processing_queue.job_added, &cus_processing_queue.mutex);
	}
	pthread_mutex_unlock(&cus_processing_queue.mutex);
	return job;
}

static struct dwarf_cu *dwarf_cus__create_cu(struct dwarf_cus *dcus, Dwarf_Die *cu_die, uint8_t pointer_size)
{
	/*
	 * DW_AT_name in DW_TAG_compile_unit can be NULL, first seen in:
	 *
	 * /usr/libexec/gcc/x86_64-redhat-linux/4.3.2/ecj1.debug
	 */
	const char *name = attr_string(cu_die, DW_AT_name, dcus->conf);
	struct cu *cu = cu__new(name ?: "", pointer_size, dcus->build_id, dcus->build_id_len, dcus->filename, dcus->conf->use_obstack);
	if (cu == NULL || cu__set_common(cu, dcus->conf, dcus->mod, dcus->elf) != 0) {
		cu__delete(cu);
		return NULL;
	}

	struct dwarf_cu *dcu = dwarf_cu__new(cu);

	if (dcu == NULL) {
		cu__delete(cu);
		return NULL;
	}

	dcu->type_unit = dcus->type_dcu;
	cu->priv = dcu;
	cu->dfops = &dwarf__ops;

	cu->id = dcus->nr_cus_created;
	dcus->nr_cus_created++;

	return dcu;
}

static int dwarf_cus__nextcu(struct dwarf_cus *dcus, struct dwarf_cu **dcu,
			     Dwarf_Die *die_mem, Dwarf_Die **cu_die,
			     uint8_t *pointer_size, uint8_t *offset_size)
{
	Dwarf_Off noff;
	size_t cuhl;
	int ret;

	cus__lock(dcus->cus);

	if (dcus->error) {
		ret = dcus->error;
		goto out_unlock;
	}

	ret = dwarf_nextcu(dcus->dw, dcus->off, &noff, &cuhl, NULL, pointer_size, offset_size);
	if (ret == 0) {
		*cu_die = dwarf_offdie(dcus->dw, dcus->off + cuhl, die_mem);
		if (*cu_die != NULL)
			dcus->off = noff;
	}

	if (ret == 0 && *cu_die != NULL) {
		*dcu = dwarf_cus__create_cu(dcus, *cu_die, *pointer_size);
		if (*dcu == NULL) {
			dcus->error = -ENOMEM;
			ret = -ENOMEM;
			goto out_unlock;
		}
		// Do it here to keep all CUs in cus->cus in the same
		// order as in the DWARF file being loaded (e.g. vmlinux)
		__cus__add(dcus->cus, (*dcu)->cu);
	}

out_unlock:
	cus__unlock(dcus->cus);

	return ret;
}

static struct cu *dwarf_loader__decode_next_cu(struct dwarf_cus *dcus)
{
	uint8_t pointer_size, offset_size;
	struct dwarf_cu *dcu = NULL;
	Dwarf_Die die_mem, *cu_die;
	int err;

	err = dwarf_cus__nextcu(dcus, &dcu, &die_mem, &cu_die, &pointer_size, &offset_size);

	if (err == 1) /* no more CUs */
		return NULL;
	else if (err)
		goto out_error;

	err = die__process_and_recode(cu_die, dcu->cu, dcus->conf);
	if (err)
		goto out_error;

	cu__finalize(dcu->cu, dcus->cus, dcus->conf);

	return dcu->cu;

out_error:
	dcus->error = err;
	fprintf(stderr, "error decoding cu %s\n", dcu && dcu->cu ? dcu->cu->name : "");
	return NULL;
}

static void *dwarf_loader__worker_thread(void *arg)
{
	struct cu_processing_job *job = NULL;
	struct dwarf_cus *dcus = arg;
	bool stop = false;
	struct cu *cu;
	int ret;

	while (!stop) {
		job = cus_queue__enqdeq_job(job);
		if (!job)
			goto out_early;

		switch (job->type) {

		case JOB_DECODE:
			cu = dwarf_loader__decode_next_cu(dcus);

			if (cu == NULL) {
				free(job);
				stop = true;
				break;
			}

			job->type = JOB_STEAL;
			job->cu = cu;
			break;

		case JOB_STEAL:
			ret = cus__steal_now(dcus->cus, job->cu, dcus->conf);
			if (ret == LSK__ABORT || ret == LSK__STOP_LOADING) {
				dcus->lsk_status = ret;
				goto out_early;
			}
			cus_queue__inc_next_cu_id();
			/* re-enqueue JOB_DECODE so that next CU is decoded from DWARF */
			job->type = JOB_DECODE;
			job->cu = NULL;
			break;

		default:
			fprintf(stderr, "Unknown dwarf_loader job type %d\n", job->type);
			goto out_early;
		}
	}

	if (dcus->error)
		goto out_early;

	return (void *)DWARF_CB_OK;
out_early:
	__atomic_store_n(&cus_processing_queue.abort, true, __ATOMIC_SEQ_CST);
	pthread_cond_signal(&cus_processing_queue.job_added);
	return (void *)DWARF_CB_ABORT;
}

/*
 * If workers pick up next cu for decoding as soon as they're ready,
 * then the memory usage may greatly increase, if the stealer can't
 * keep up with incoming work.
 * If we want to avoid this there needs to be a limit on how many
 * decoded, but not yet stolen, CUs we allow to hold in memory. When
 * this limit is reached the workers will wait for more CUs to get
 * stolen.
 * The limit is enforced by the number of JOB_DECODE jobs we enqueue
 * before the workers have started decoding.  A job serves as a
 * "ticket": worker can proceed with decoding only if it has a ticket.
 *
 * As for the value of this limit, it must be at least N, where N is
 * the number of workers.  If the limit < N, some workers will never
 * work. Setting the limit higher, while allows for higher memory
 * consumption, does not necessarily improves the total pahole
 * runtime, likely due to increased concurrent memory allocation.
 *
 * Here are some data points that led to the chosen value:
 *
 * perf stat -e cpu-clock -r13 ... pahole -J -j$(nproc) ... vmlinux
 *   limit=N       1.58878 +- 0.00859 seconds time elapsed  ( +-  0.54% )
 *   limit=Nx2     1.58532 +- 0.00405 seconds time elapsed  ( +-  0.26% )  # best
 *   limit=Nx4     1.59415 +- 0.00413 seconds time elapsed  ( +-  0.26% )
 *   limit=Nx8     1.62584 +- 0.00448 seconds time elapsed  ( +-  0.28% )
 *   limit=Nx1024  1.92333 +- 0.00765 seconds time elapsed  ( +-  0.40% )
 */
static inline int dwarf_loader__decoded_cus_limit(const struct conf_load *conf)
{
	return conf->nr_jobs > 0 ? conf->nr_jobs * 2 : 2;
}

static int dwarf_cus__process_cus(struct dwarf_cus *dcus)
{
	int nr_workers = dcus->conf->nr_jobs > 0 ? dcus->conf->nr_jobs : 1;
	pthread_t workers[nr_workers];
	struct cu_processing_job *job;
	int i;

	cus_queue__init();

	/* Fill up the queue with JOB_DECODE jobs.
	 */
	for (i = 0; i < dwarf_loader__decoded_cus_limit(dcus->conf); i++) {
		job = calloc(1, sizeof(*job));
		if (!job) {
			dcus->error = -ENOMEM;
			goto out_early;
		}
		job->type = JOB_DECODE;
		/* no need for locks, workers were not started yet */
		list_add(&job->node, &cus_processing_queue.jobs);
	}

	/* Workers that are already running read dcus->error, so don't store
	 * pthread_create() errors there.  The queue doesn't depend on the
	 * number of workers: carry on with the ones that did start, or do
	 * the work in this thread if none did.
	 */
	for (i = 0; i < nr_workers; ++i) {
		int err = pthread_create(&workers[i], NULL,
					 dwarf_loader__worker_thread, dcus);

		if (err) {
			fprintf(stderr, "pahole: started %d of %d DWARF loader threads: %s\n",
				i, nr_workers, strerror(err));
			break;
		}
	}

	if (i == 0) {
		void *res = dwarf_loader__worker_thread(dcus);

		if (res != NULL)
			dcus->error = (long)res;
	}

	while (--i >= 0) {
		void *res;
		int err = pthread_join(workers[i], &res);

		if (err == 0 && res != NULL)
			dcus->error = (long)res;
	}

out_early:
	cus_queue__destroy();

	return dcus->error;
}

static int cus__merge_and_process_cu(struct cus *cus, struct conf_load *conf,
				     Dwfl_Module *mod, Dwarf *dw, Elf *elf,
				     const char *filename,
				     const unsigned char *build_id,
				     int build_id_len,
				     struct dwarf_cu *type_dcu)
{
	uint8_t pointer_size, offset_size;
	struct dwarf_cu *dcu = NULL;
	Dwarf_Off off = 0, noff;
	struct cu *cu = NULL;
	bool kept_cu = false;
	size_t cuhl;

	while (dwarf_nextcu(dw, off, &noff, &cuhl, NULL, &pointer_size,
			    &offset_size) == 0) {
		Dwarf_Die die_mem;
		Dwarf_Die *cu_die = dwarf_offdie(dw, off + cuhl, &die_mem);

		if (cu_die == NULL)
			break;

		if (cu == NULL) {
			cu = cu__new("", pointer_size, build_id, build_id_len,
				     filename, conf->use_obstack);
			if (cu == NULL || cu__set_common(cu, conf, mod, elf) != 0)
				goto out_abort;

			dcu = zalloc(sizeof(*dcu));
			if (dcu == NULL)
				goto out_abort;

			/* Merged cu tends to need a lot more memory.
			 * Let us start with max_hashtags__bits and
			 * go down to find a proper hashtag bit value.
			 */
			uint32_t default_hbits = hashtags__bits;
			for (hashtags__bits = max_hashtags__bits;
			     hashtags__bits >= default_hbits;
			     hashtags__bits--) {
				if (dwarf_cu__init(dcu, cu) == 0)
					break;
			}
			if (hashtags__bits < default_hbits)
				goto out_abort;

			dcu->cu = cu;
			dcu->type_unit = type_dcu;
			dcu->dw = dw;
			dcu->conf = conf;
			cu->priv = dcu;
			cu->dfops = &dwarf__ops;

			/*
			 * Check for a dwz alternate debug file.  Create
			 * a separate dwarf_cu with its own hash tables
			 * for the alt file's offset space, so that
			 * DW_FORM_GNU_ref_alt references during
			 * die__process_unit() can be hashed and looked
			 * up without colliding with main-file offsets.
			 *
			 * Pre-process all partial units in the alt file
			 * so that DW_FORM_GNU_ref_alt references from
			 * regular attributes (DW_AT_abstract_origin,
			 * DW_AT_type, etc. on inlined_subroutines and
			 * other DIEs) can be resolved.  These direct
			 * references can point to any DIE in the alt
			 * file, not just those in explicitly imported
			 * partial units.
			 */
			Dwarf *alt_dw = dwarf_getalt(dw);

			if (alt_dw != NULL) {
				struct dwarf_cu *alt_dcu = dwarf_cu__new(cu);

				if (alt_dcu == NULL)
					goto out_abort;

				alt_dcu->cu = cu;
				dcu->alt = alt_dcu;

				Dwarf_Off alt_off = 0, alt_noff;
				size_t alt_cuhl;

				/*
				 * First pass: register all alt PUs so that
				 * forward references between them can be
				 * resolved during processing.
				 */
				while (dwarf_nextcu(alt_dw, alt_off, &alt_noff,
						   &alt_cuhl, NULL, NULL, NULL) == 0) {
					Dwarf_Die alt_die_mem;

					if (dwarf_offdie(alt_dw, alt_off + alt_cuhl,
							 &alt_die_mem) != NULL &&
					    !dwarf_cu__alt_pu_visited(dcu, alt_off + alt_cuhl)) {
						if (dwarf_cu__add_alt_pu(dcu, alt_off + alt_cuhl, alt_noff))
							goto out_abort;
					}
					alt_off = alt_noff;
				}

				/* Second pass: process DIEs now that all PUs
				 * are in the array and can be marked as hit.
				 */
				dcu->processing_alt = true;

				for (uint32_t i = 0; i < dcu->nr_alt_pus; i++) {
					Dwarf_Die alt_cu_die, alt_child;

					if (dwarf_offdie(alt_dw, dcu->alt_pus[i].start,
							 &alt_cu_die) != NULL &&
					    dwarf_child(&alt_cu_die, &alt_child) == 0) {
						if (die__process_unit(&alt_child, cu, conf, 0) != 0)
							goto out_abort;
					}
				}

				dcu->processing_alt = false;
			}

			cu->language = attr_numeric(cu_die, DW_AT_language);
			cu->producer_clang = attr_producer_clang(cu_die);
			cus__add(cus, cu);
		}

		bool filtered = false;

		if (conf->early_cu_filter) {
			struct cu unmerged_cu = {
				.name	  = attr_string(cu_die, DW_AT_name, conf),
				.language = attr_numeric(cu_die, DW_AT_language),
			};

			filtered = conf->early_cu_filter(&unmerged_cu) == NULL;
			if (filtered && dwarf_cu__add_excluded_cu(dcu, off, noff))
				goto out_abort;
		}

		/*
		 * pahole filters the merged CU by language again, so it must
		 * not keep the language of a CU filtered out here.
		 */
		if (!filtered && !kept_cu) {
			cu->language = attr_numeric(cu_die, DW_AT_language);
			cu->producer_clang = attr_producer_clang(cu_die);
			kept_cu = true;
		}

		Dwarf_Die child;
		if (!filtered && dwarf_child(cu_die, &child) == 0 &&
		    die__process_unit(&child, cu, conf, 0) != 0)
			goto out_abort;

		off = noff;
	}

	if (cu == NULL)
		return 0;

	if (dcu)
		dwarf_cu__prune_unreferenced_alt_pus(dcu);

	/* process merged cu */
	if (cu__recode_dwarf_types(cu) != LSK__KEEPIT)
		goto out_abort;

	/*
	 * for lto build, the function return type may not be
	 * resolved due to the return type of a subprogram is
	 * encoded in another subprogram through abstract_origin
	 * tag. Let us visit all subprograms again to resolve this.
	 */
	if (cu__resolve_func_ret_types_optimized(cu, conf) != LSK__KEEPIT)
		goto out_abort;

	cu__finalize(cu, cus, conf);
	if (cus__steal_now(cus, cu, conf) == LSK__ABORT)
		goto out_abort;

	return 0;

out_abort:
	dwarf_cu__delete(cu);
	cu__delete(cu);
	return DWARF_CB_ABORT;
}

static int cus__load_module(struct cus *cus, struct conf_load *conf,
			    Dwfl_Module *mod, Dwarf *dw, Elf *elf,
			    const char *filename)
{
	const unsigned char *build_id = NULL;
#ifdef HAVE_DWFL_MODULE_BUILD_ID
	GElf_Addr vaddr;
	int build_id_len = dwfl_module_build_id(mod, &build_id, &vaddr);
#else
	int build_id_len = 0;
#endif
	struct cu *type_cu;
	struct dwarf_cu *type_dcu;
	int type_lsk = LSK__KEEPIT;
	int lsk_worker_status = LSK__ABORT;

	int res = __cus__load_debug_types(cus, conf, mod, dw, elf, filename, build_id, build_id_len, &type_cu, &type_dcu);
	if (res != 0)
		return res;

	if (type_cu != NULL) {
		cu__finalize(type_cu, cus, conf);
		if (conf && conf->steal)
			type_lsk = conf->steal(type_cu, conf);
		/* Defer cu__delete() for LSK__DELETE until after main
		 * CUs are processed — they need type_dcu alive for
		 * DW_FORM_ref_sig8 resolution.  Remove from the list
		 * now so the consumer doesn't see it twice. */
		if (type_lsk == LSK__DELETE)
			cus__remove(cus, type_cu);
	}

	bool uses_alt_refs;
	bool merging_cu = cus__merging_cu(dw, elf, &uses_alt_refs);
	Dwarf *alt_dw = dwarf_getalt(dw);

	/* The file was dwz'd with -m (types moved to an alternate
	 * debug file) but the alt file couldn't be loaded.  Warn once
	 * per file — a process-wide static would hide later files
	 * with the same problem when processing many debuginfo files
	 * in a single invocation. */
	if (uses_alt_refs && alt_dw == NULL) {
		fprintf(stderr,
			"WARNING: could not resolve dwz alternate debug file for %s\n"
			"         (.gnu_debugaltlink target missing or build-id mismatch?)\n"
			"         Some types will not be available.\n"
			"         Installing the matching debuginfo package may fix this.\n",
			filename);
	}

	if (conf->force_cu_merging || merging_cu || alt_dw != NULL) {
		res = cus__merge_and_process_cu(cus, conf, mod, dw, elf, filename,
						build_id, build_id_len,
						type_cu ? type_dcu : NULL);
	} else {
		struct dwarf_cus dcus = {
			.off      = 0,
			.cus      = cus,
			.conf     = conf,
			.mod      = mod,
			.dw       = dw,
			.elf      = elf,
			.filename = filename,
			.type_dcu = type_cu ? type_dcu : NULL,
			.build_id = build_id,
			.build_id_len = build_id_len,
			.nr_cus_created = 0,
		};
		res = dwarf_cus__process_cus(&dcus);
		lsk_worker_status = dcus.lsk_status;
	}

	/* Deferred type CU cleanup: now that main CUs have finished
	 * resolving DW_FORM_ref_sig8 refs through type_dcu, it is
	 * safe to free the type CU. */
	if (type_cu != NULL && type_lsk == LSK__DELETE)
		cu__delete(type_cu);

	if (res && lsk_worker_status == LSK__ABORT)
		return res;

	return DWARF_CB_OK;
}

struct process_dwflmod_parms {
	struct cus	 *cus;
	struct conf_load *conf;
	const char	 *filename;
	uint32_t	 nr_dwarf_sections_found;
};

static int cus__process_dwflmod(Dwfl_Module *dwflmod,
				void **userdata __maybe_unused,
				const char *name __maybe_unused,
				Dwarf_Addr base __maybe_unused,
				void *arg)
{
	struct process_dwflmod_parms *parms = arg;
	struct cus *cus = parms->cus;

	GElf_Addr dwflbias;
	/*
	 * Does the relocation and saves the elf for later processing
	 * by the stealer, such as pahole_stealer, so that it don't
	 * have to create another Elf instance just to do things like
	 * reading this ELF file symtab to do CTF encoding of the
	 * DW_TAG_suprogram tags (functions).
	 */
	Elf *elf = dwfl_module_getelf(dwflmod, &dwflbias);

	Dwarf_Addr dwbias;
	Dwarf *dw = dwfl_module_getdwarf(dwflmod, &dwbias);

	int err = DWARF_CB_OK;
	if (dw != NULL) {
		++parms->nr_dwarf_sections_found;
		err = cus__load_module(cus, parms->conf, dwflmod, dw, elf,
				       parms->filename);
	}
	/*
	 * XXX We will fall back to try finding other debugging
	 * formats (CTF), so no point in telling this to the user
	 * Use for debugging.
	 * else
	 *   fprintf(stderr,
	 *         "%s: can't get debug context descriptor: %s\n",
	 *	__func__, dwfl_errmsg(-1));
	 */

	return err;
}

static void dwarf_loader__exit(struct cus *cus)
{
	Dwfl *dwfl = cus__priv(cus);

	if (dwfl) {
		dwfl_end(dwfl);
		cus__set_priv(cus, NULL);
	}
}

static int cus__process_file(struct cus *cus, struct conf_load *conf, int fd,
			     const char *filename)
{
	/* Duplicate an fd for dwfl_report_offline to swallow.  */
	int dwfl_fd = dup(fd);

	if (dwfl_fd < 0)
		return -1;

	/*
	 * Use libdwfl in a trivial way to open the libdw handle for us.
	 * This takes care of applying relocations to DWARF data in ET_REL
	 * files.
	 */

	static const Dwfl_Callbacks callbacks = {
		.section_address = dwfl_offline_section_address,
		.find_debuginfo	 = dwfl_standard_find_debuginfo,
		/* We use this table for core files too.  */
		.find_elf	 = dwfl_build_id_find_elf,
	};

	Dwfl *dwfl = dwfl_begin(&callbacks);

	cus__set_priv(cus, dwfl);
	cus__set_loader_exit(cus, dwarf_loader__exit);

	if (dwfl_report_offline(dwfl, filename, filename, dwfl_fd) == NULL)
		return -1;

	dwfl_report_end(dwfl, NULL, NULL);

	struct process_dwflmod_parms parms = {
		.cus  = cus,
		.conf = conf,
		.filename = filename,
		.nr_dwarf_sections_found = 0,
	};

	/* Process the one or more modules gleaned from this file. */
	int err = dwfl_getmodules(dwfl, cus__process_dwflmod, &parms, 0);
	if (err)
		return -1;

	// We can't call dwfl_end(dwfl) here, as we keep pointers to strings
	// allocated by libdw that will be freed at dwfl_end(), so leave this for
	// cus__delete().
	return parms.nr_dwarf_sections_found ? 0 : -1;
}

static int dwarf__load_file(struct cus *cus, struct conf_load *conf,
			    const char *filename)
{
	int fd, err;

	if (conf->max_hashtable_bits != 0) {
		if (conf->max_hashtable_bits > 31)
			return -E2BIG;

		max_hashtags__bits = conf->max_hashtable_bits;
	}

	if (conf->hashtable_bits != 0) {
		if (conf->hashtable_bits > max_hashtags__bits)
			return -E2BIG;

		hashtags__bits = conf->hashtable_bits;
	} else if (hashtags__bits > max_hashtags__bits)
		return -EINVAL;

	elf_version(EV_CURRENT);

	fd = open(filename, O_RDONLY);

	if (fd == -1)
		return -1;

	err = cus__process_file(cus, conf, fd, filename);
	close(fd);

	return err;
}

struct debug_fmt_ops dwarf__ops = {
	.name		     = "dwarf",
	.load_file	     = dwarf__load_file,
	.tag__decl_file	     = dwarf_tag__decl_file,
	.tag__decl_line	     = dwarf_tag__decl_line,
	.tag__orig_id	     = dwarf_tag__orig_id,
	.cu__delete	     = dwarf_cu__delete,
	.tag__alloc	     = tag__alloc,
	.tag__free	     = tag__free,
	.has_alignment_info  = true,
};
