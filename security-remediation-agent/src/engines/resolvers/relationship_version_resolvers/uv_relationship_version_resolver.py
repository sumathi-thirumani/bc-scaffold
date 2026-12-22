"""Resolve uv lockfile dependency paths from workspace declarations."""
import logging
from collections import defaultdict
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

from packaging.utils import canonicalize_name

logger = logging.getLogger(__name__)


class UvRelationshipVersionResolver:
    def __init__(self, lock_text):
        data = tomllib.loads(lock_text)
        self.entries = {}
        self.by_name = defaultdict(list)
        self.parents = defaultdict(list)
        members = {canonicalize_name(n) for n in data.get('manifest', {}).get('members', [])}
        for entry in data.get('package', []):
            # Projects with a dynamic version have no "version"; they must stay in the graph
            # because they are the roots the dependency paths end at.
            if not entry.get('name'):
                continue
            key = (canonicalize_name(entry['name']), entry.get('version'), str(entry.get('source', {})))
            self.entries[key] = entry
            self.by_name[key[0]].append(key)
        self.workspace = {key for key, entry in self.entries.items()
                          if key[0] in members or 'editable' in entry.get('source', {}) or 'virtual' in entry.get('source', {})}
        for parent, entry in self.entries.items():
            dependencies = list(entry.get('dependencies', []))
            for section in ('optional-dependencies', 'dev-dependencies'):
                for group in entry.get(section, {}).values():
                    dependencies.extend(group)
            for dep in dependencies:
                name = canonicalize_name(dep.get('name', ''))
                candidates = [key for key in self.by_name.get(name, [])
                              if (not dep.get('version') or key[1] == dep['version'])
                              and (not dep.get('source') or self.entries[key].get('source') == dep['source'])]
                if len(candidates) == 1:
                    self.parents[candidates[0]].append(parent)
                elif candidates:
                    logger.warning(
                        "Ignoring ambiguous uv.lock dependency %s of %s: %d locked candidates match %s",
                        name, parent[0], len(candidates), dep,
                    )
                else:
                    logger.debug("uv.lock dependency %s of %s has no locked package", name, parent[0])

    def resolve(self, name):
        occurrences = []
        for target in self.by_name.get(canonicalize_name(name), []):
            paths, pending, truncated = [], [(target,)], False
            while pending:
                path = pending.pop()
                for parent in self.parents.get(path[-1], []):
                    if parent in path:
                        continue
                    if parent in self.workspace:
                        paths.append(tuple(reversed(path)))
                        if len(paths) >= 200:
                            truncated = True
                            break
                    else:
                        pending.append((*path, parent))
                if truncated:
                    break
            def node(key):
                return {'package': self.entries[key]['name'], 'version': key[1]}
            introducers = {path[0]: node(path[0]) for path in paths if path[0] != target}
            occurrences.append({'package': self.entries[target]['name'], 'version': target[1],
                                'is_root': any(p in self.workspace for p in self.parents.get(target, [])),
                                'introducers': list(introducers.values()),
                                'paths': [[node(key) for key in path] for path in paths],
                                'paths_truncated': truncated,
                                'resolution_scope': 'uv.lock dependency graph; markers and extras not evaluated'})
        return {'package': name, 'occurrences': occurrences}
