import re

re_content = re.compile(r'(post|blog)s?|docs|support/|/(\d{4}|pages?)/\d+/')
# known content prefixes, bucketed by length: {length: {prefix, ...}}
# lets us test a path against every known prefix with one set lookup per
# distinct length instead of scanning the whole prefix list
content_patterns = {}

"""
--- NOTE ---

If any active filter returns False, the url will be removed

The returned value of a filter function should be set according to whether we want to keep
the url or not, it has nothing to say about filter's name or percieved functionality
"""

def check_ext(path, exts):
	"""
	not a filter, checks if a url has an extension and if it's in the given list
	"""
	if '.' not in path[path.rfind('/') + 1:]:
		return False, False
	return True, path.lower().endswith(exts)

def has_ext(path, params, meta):
	"""
	returns True if url has extension e.g. example.com/about-us/team.php
	"""
	has_ext, _ = check_ext(path, ())
	return has_ext

def no_ext(path, params, meta):
	"""
	returns True if url has no extension e.g. example.com/about-us/team
	"""
	has_ext, _ = check_ext(path, ())
	return not has_ext

def has_params(path, params, meta):
	"""
	returns True if url has parameters
	"""
	return len(params) != 0

def no_params(path, params, meta):
	"""
	returns True if url has no parameters
	"""
	return len(params) == 0

def whitelisted(path, params, meta):
	"""
	returns True if url has no extension or has a whitelisted extension
	"""
	has_ext, is_ext = check_ext(path, meta['ext_list'])
	return is_ext or (not meta['strict'] and not has_ext)

def blacklisted(path, params, meta):
	"""
	returns True if url has no extension or doesn't have a blacklisted extension
	"""
	has_ext, is_ext = check_ext(path, meta['ext_list'])
	return not is_ext or (not meta['strict'] and not has_ext)

def remove_content(path, params, meta):
	"""
	checks if a path is likely to contain
	human written content e.g. a blog

	returns False if it is
	"""
	if path.count('-') > 3:
		for part in path.split('/'):
			if part.count('-') > 3:
				return False
	path_len = len(path)
	for length, prefixes in content_patterns.items():
		if length <= path_len and path[:length] in prefixes:
			return False
	match = re_content.search(path)
	if match:
		prefix = path[:match.end()]
		bucket = content_patterns.get(len(prefix))
		if bucket is None:
			content_patterns[len(prefix)] = {prefix}
		else:
			bucket.add(prefix)
	return True

def has_vuln_param(path, params, meta):
	"""
	checks if a url has a vulnerable parameter
	"""
	for param in params:
		if param in meta['vuln_params']:
			return True
