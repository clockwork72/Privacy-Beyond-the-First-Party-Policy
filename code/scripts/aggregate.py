"""Aggregate per-candidate labels into object counts and category matrices."""
from collections import Counter, defaultdict

PATTERNS = ('Π₁', 'Π₂', 'Π₃', 'Π₄')
MISMATCHES = {'contradiction', 'difference'}


def aggregate(manifest, metadata, rows):
    """One record per candidate; category denominators include zero-flag pairs."""
    by_pair = defaultdict(list)
    objects = defaultdict(Counter)
    actions = Counter()
    cross_objects = 0
    for row in rows:
        if row['relation'] not in MISMATCHES:
            continue
        by_pair[row['pair_id']].append(row)
        distinct = {row['statement_1_data_object'], row['statement_2_data_object']}
        cross_objects += len(distinct) == 2
        for obj in distinct:
            objects[obj][row['pattern']] += 1
        actions.update([row['statement_1_action'], row['statement_2_action']])
    vertical = defaultdict(lambda: {'n_pairs': 0, 'n_conflicted': 0,
                                    'confirmed_by_pattern': Counter(), 'confirmed_total': 0})
    cells = defaultdict(lambda: {'n': 0, 'conflicted': 0})
    type_by_category = defaultdict(lambda: defaultdict(set))
    for pair in manifest.values():
        cat = metadata['website_categories'][pair['site']] or '(unclassified website)'
        matches = by_pair.get(pair['pair_id'], [])
        group = vertical[cat]
        group['n_pairs'] += 1
        group['n_conflicted'] += bool(matches)
        group['confirmed_total'] += len(matches)
        group['confirmed_by_pattern'].update(r['pattern'] for r in matches)
        for row in matches:
            type_by_category[cat][row['relation']].add(pair['pair_id'])
        for service in metadata['vendor_categories'][pair['vendor_domain']]:
            cell = cells[f'{cat}||{service}']
            cell['n'] += 1
            cell['conflicted'] += bool(matches)
    n = sum(len(v) for v in by_pair.values())
    assert sum(actions.values()) == 2 * n
    assert sum(sum(v.values()) for v in objects.values()) == n + cross_objects
    return {
        # Retain the old renderer's JSON keys; "confirmed" is only a legacy
        # field name. All captions/axes and provenance below say model-classified.
        'object_pattern_matrix': {
            'rule': 'Once per distinct data object among the two statements, per model-classified mismatch record',
            'confirmed_total': n, 'cross_object': cross_objects,
            'objects': {o: {p: c[p] for p in PATTERNS}
                        for o, c in sorted(objects.items(), key=lambda kv: (-sum(kv[1].values()), kv[0]))},
        },
        'vertical_pattern_matrix': {'rule': 'Model-classified contradiction or disclosure asymmetry',
                                    'categories': dict(sorted(vertical.items()))},
        'fp_tp_heatmap_matrix': dict(sorted(cells.items())),
        'details': {
            'mismatch_records': n, 'affected_pairs': len(by_pair),
            'action_statement_occurrences': dict(actions),
            'statement_occurrences': 2 * n,
            'type_pairs_by_website_category': {c: {t: len(v) for t, v in ts.items()}
                                              for c, ts in type_by_category.items()},
            'warning': 'Types may overlap within a pair; vendor service categories may overlap. These are model outputs, not human validation.',
        },
    }
