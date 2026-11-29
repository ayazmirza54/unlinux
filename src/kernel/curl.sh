#!/bin/sh
# curl for unlinux. A browser tab has no raw sockets, so requests go through the
# page's fetch() by way of /dev/fetch, and the browser's CORS rules apply.
# Protocol: write "METHOD URL\nMODE\n" + header lines + "\n" + body; read back
# "CODE MESSAGE\n" then the content (MODE: body, headers or both). CODE 0 = failed.
method= mode=body out= silent= fail= data= dfile= url= hdrs=
nl='
'
while [ $# -gt 0 ]; do
	case "$1" in
	-[!-]?*) # bundled short flags (-fsSL), or a flag with its value attached (-XPOST)
		f=${1%"${1#-?}"} r=${1#-?}
		shift
		case "$f" in -o | -X | -H | -d | -A) set -- "$f" "$r" "$@" ;; *) set -- "$f" "-$r" "$@" ;; esac
		continue ;;
	-s | --silent) silent=1 ;;
	-S | --show-error | -L | --location | -k | --insecure | --compressed | -#) ;; # fetch always follows redirects and checks TLS
	-f | --fail) fail=1 ;;
	-i | --include) mode=both ;;
	-I | --head) mode=headers method=HEAD ;;
	-o | --output) out=$2; shift ;;
	-O | --remote-name) out=//remote ;;
	-X | --request) method=$2; shift ;;
	-H | --header) hdrs="$hdrs$2$nl"; shift ;;
	-A | --user-agent) shift ;; # browsers don't let pages set User-Agent
	-d | --data | --data-raw | --data-binary)
		case "$2" in @*) dfile=${2#@} ;; *) data=$2 ;; esac
		[ -n "$method" ] || method=POST
		shift ;;
	-V | --version) echo "curl (unlinux) 1.0: HTTP(S) through the browser's fetch()"; exit 0 ;;
	-h | --help)
		echo "usage: curl [-s] [-f] [-i|-I] [-X METHOD] [-H 'Name: value'] [-d DATA|@FILE] [-o FILE|-O] URL"
		echo "Requests go through the browser, so sites must allow cross-origin requests (CORS)."
		exit 0 ;;
	-*) echo "curl: option $1: not supported by unlinux curl (see curl --help)" >&2; exit 2 ;;
	*) url=$1 ;;
	esac
	shift
done
[ -n "$url" ] || { echo "curl: no URL specified (see curl --help)" >&2; exit 2; }
case "$url" in http://* | https://*) ;; *) url="https://$url" ;; esac # an https page can't fetch plain http
[ -n "$method" ] || method=GET
if [ "$out" = //remote ]; then
	out=${url##*/}; out=${out%%\?*}
	[ -n "$out" ] || { echo "curl: (23) Remote file name has no length" >&2; exit 23; }
fi

exec 3<>/dev/fetch || exit 7
{
	printf '%s %s\n%s\n%s\n' "$method" "$url" "$mode" "$hdrs"
	if [ -n "$dfile" ]; then cat "$dfile"; else printf '%s' "$data"; fi
} >&3
read -r code msg <&3 # the first read sends the request and waits for the reply
if [ "$code" = 0 ]; then
	[ -n "$silent" ] || echo "curl: (7) $msg" >&2
	exit 7
fi
if [ -n "$fail" ] && [ "$code" -ge 400 ]; then
	[ -n "$silent" ] || echo "curl: (22) The requested URL returned error: $code" >&2
	exit 22
fi
if [ -n "$out" ]; then cat <&3 >"$out"; else cat <&3; fi
