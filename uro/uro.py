import argparse
import io
import re
import sys
from urllib.parse import urlparse

from uro.utils import *
from uro.filters import *

try:
	from signal import signal, SIGPIPE, SIG_DFL
	signal(SIGPIPE, SIG_DFL)
except ImportError:
	pass

parser = argparse.ArgumentParser()
parser.add_argument('-i', help='file containing urls', dest='input_file')
parser.add_argument('-o', help='output file', dest='output_file')
parser.add_argument('-w', '--whitelist', help='only keep these extensions and extensionless urls', dest='whitelist', nargs='+')
parser.add_argument('-b', '--blacklist', help='remove these extensions', dest='blacklist', nargs='+')
parser.add_argument('-f', '--filters', help='additional filters, read docs', dest='filters', nargs='+')
args = parser.parse_args()

filter_map = {
	'hasext': has_ext,
	'noext': no_ext,
	'hasparams': has_params,
	'noparams': no_params,
	'removecontent': remove_content,
	'blacklist': blacklisted,
	'whitelist': whitelisted,
	'vuln': has_vuln_param,
}

filters = clean_nargs(args.filters)
active_filters = ['removecontent']

if 'allexts' in filters:
	filters.remove('allexts')
else:
	if args.whitelist:
		active_filters.append('whitelist')
	else:
		active_filters.append('blacklist')

for i in filters:
	if i in filter_map or i in ('keepcontent', 'keepslash'):
		active_filters.append(i)
	elif i + 's' in filter_map:
		active_filters.append(i + 's')
	elif i[:-1] in filter_map:
		active_filters.append(i[:-1])
	else:
		print('[ERROR] Invalid filter:', i, file=sys.stderr)
		exit(1)

if 'keepcontent' in active_filters:
	active_filters.remove('removecontent')
	active_filters.remove('keepcontent')

keepslash = True if 'keepslash' in active_filters else False
if keepslash:
	active_filters.remove('keepslash')

urlmap = {}
params_seen = set()
patterns_seen = set()

re_int = re.compile(r'/\d+([?/]|$)')

ext_list = tuple(clean_nargs(args.blacklist)) if args.blacklist else tuple(('css', 'png', 'jpg', 'jpeg', 'svg',
	'ico','webp', 'scss','tif','tiff','ttf','otf','woff','woff2', 'gif',
	'pdf', 'bmp', 'eot', 'mp3', 'mp4', 'avi'
))

vuln_params = set(['file', 'document', 'folder', 'root', 'path', 'pg', 'style', 'pdf', 'template', 'php_path', 'doc', 'page', 'name', 'cat', 'dir', 'action', 'board', 'date', 'detail', 'download', 'prefix', 'include', 'inc', 'locate', 'show', 'site', 'type', 'view', 'content', 'layout', 'mod', 'conf', 'daemon', 'upload', 'log', 'ip', 'cli', 'cmd', 'exec', 'command', 'execute', 'ping', 'query', 'jump', 'code', 'reg', 'do', 'func', 'arg', 'option', 'load', 'process', 'step', 'read', 'function', 'req', 'feature', 'exe', 'module', 'payload', 'run', 'print', 'callback', 'checkout', 'checkout_url', 'continue', 'data', 'dest', 'destination', 'domain', 'feed', 'file_name', 'file_url', 'folder_url', 'forward', 'from_url', 'go', 'goto', 'host', 'html', 'image_url', 'img_url', 'load_file', 'load_url', 'login_url', 'logout', 'navigation', 'next', 'next_page', 'Open', 'out', 'page_url', 'port', 'redir', 'redirect', 'redirect_to', 'redirect_uri', 'redirect_url', 'reference', 'return', 'return_path', 'return_to', 'returnTo', 'return_url', 'rt', 'rurl', 'target', 'to', 'uri', 'url', 'val', 'validate', 'window', 'q', 's', 'search', 'lang', 'keyword', 'keywords', 'year', 'email', 'p', 'jsonp', 'api_key', 'api', 'password', 'emailto', 'token', 'username', 'csrf_token', 'unsubscribe_token', 'id', 'item', 'page_id', 'month', 'immagine', 'list_type', 'terms', 'categoryid', 'key', 'l', 'begindate', 'enddate', 'select', 'report', 'role', 'update', 'user', 'sort', 'where', 'params', 'row', 'table', 'from', 'sel', 'results', 'sleep', 'fetch', 'order', 'column', 'field', 'delete', 'string', 'number', 'filter', 'access', 'admin', 'dbg', 'debug', 'edit', 'grant', 'test', 'alter', 'clone', 'create', 'disable', 'enable', 'make', 'modify', 'rename', 'reset', 'shell', 'toggle', 'adm', 'cfg', 'open', 'img', 'filename', 'preview', 'activity'])

if args.whitelist:
	ext_list = tuple(clean_nargs(args.whitelist))


# built once instead of per url; the filter functions never mutate it
meta = {
	'strict': True if ('hasext' or 'noext') in filters else False,
	'ext_list': ext_list,
	'vuln_params': vuln_params,
}

# resolve filter names to functions once, so the hot loop skips the dict lookups
active_filter_funcs = [filter_map[name] for name in active_filters]

# shared placeholder for the common case of a url without ;params and without a
# fragment, so the overwhelming majority of entries allocate nothing extra
NO_EXTRA = ('', '')


def url_extra(url):
	"""
	the bits of a url uro keeps but never keys on: ;params and #fragment
	"""
	if url.params or url.fragment:
		return (url.params, url.fragment)
	return NO_EXTRA


def create_pattern(path):
	"""
	creates patterns for urls with integers in them

	the result is only ever used as a key in patterns_seen, never matched
	against, so it stays a string instead of a compiled pattern
	"""
	parts = re.escape(path).split('/')
	last_index = 0
	for i, part in enumerate(parts):
		if part.isdigit():
			last_index = i
			parts[i] = '\\d+'
	return '/'.join(parts[:last_index + 1])


def apply_filters(path, params):
	"""
	apply filters to a url
	returns True if the url should be kept
	"""
	for filter_func in active_filter_funcs:
		if not filter_func(path, params, meta):
			return False
	return True


def process_url(url):
	"""
	processes a url
	"""
	host = url.scheme + '://' + url.netloc
	host_map = urlmap.get(host)
	if host_map is None:
		host_map = urlmap[host] = {}
	path, params = url.path, params_to_dict(url.query)
	if not apply_filters(path, params):
		return
	new_params = [param for param in params if param not in params_seen] if params else []
	params_seen.update(new_params)
	# each entry is (list of param dicts, union of their keys, extras); keeping
	# the union around avoids rebuilding it from scratch on every duplicate path.
	# extras runs parallel to the output lines: an empty param_sets still means
	# one line, so extras always holds at least one element.
	entry = host_map.get(path)
	if entry is None:
		# the pattern check has to stay ahead of the entry creation below,
		# otherwise a url we are about to drop would still add an output line
		if re_int.search(path):
			pattern = create_pattern(path)
			if pattern in patterns_seen:
				return
			patterns_seen.add(pattern)
		param_sets, seen_keys = [], set()
		host_map[path] = (param_sets, seen_keys, [url_extra(url)])
		if params:
			param_sets.append(params)
			seen_keys.update(params)
	else:
		param_sets, seen_keys, extras = entry
		if new_params or not seen_keys.issuperset(params):
			if param_sets:
				extras.append(url_extra(url))
			else:
				# the bare line is replaced by this url's line, so its extras go too
				extras[0] = url_extra(url)
			param_sets.append(params)
			seen_keys.update(params)
		# a duplicate contributes nothing: every output line carries the extras
		# of the url that created it, so uro never emits a url it never saw


def process_line(line):
	"""
	processes a single line from input
	"""
	cleanline = line.strip() if keepslash else line.strip().rstrip('/')
	try:
		parsed_url = urlparse(cleanline)
		if parsed_url.netloc:
			process_url(parsed_url)
	except ValueError:
		pass

def main():
	if args.input_file:
		with open(args.input_file, 'r', encoding='utf-8', errors='ignore') as input_file:
			for line in input_file:
				process_line(line)
	elif not sys.stdin.isatty():
		for line in io.TextIOWrapper(sys.stdin.buffer, encoding='utf-8', errors='ignore'):
			process_line(line)
	else:
		print('[ERROR] No input file or stdin.', file=sys.stderr)
		exit(1)

	output = open(args.output_file, 'a+') if args.output_file else sys.stdout
	try:
		# batching the lines keeps us out of one write call per url
		buffer = []
		for host, value in urlmap.items():
			for path, (param_sets, _, extras) in value.items():
				base = host + path
				if param_sets:
					# indexed on purpose: zip would silently drop lines if the
					# two lists ever fell out of step, an IndexError says so
					for i, param in enumerate(param_sets):
						path_params, fragment = extras[i]
						line = base
						if path_params:
							line += ';' + path_params
						line += dict_to_params(param)
						if fragment:
							line += '#' + fragment
						buffer.append(line + '\n')
				else:
					path_params, fragment = extras[0]
					line = base
					if path_params:
						line += ';' + path_params
					if fragment:
						line += '#' + fragment
					buffer.append(line + '\n')
				if len(buffer) >= 8192:
					output.writelines(buffer)
					buffer.clear()
		if buffer:
			output.writelines(buffer)
	finally:
		if output is not sys.stdout:
			output.close()
