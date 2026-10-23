# shellcheck shell=bash
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# Helpers of the freeipa-ng server image entrypoint (init-data) and of
# ipa-server-configure-first, installed as
# /usr/libexec/ipa-ng/container/lib.sh. Every function works on the paths
# given as arguments (or $NG_DATA), so container/tests/ng/test-lib.sh can
# exercise them on a scratch directory.

NG_DATA=${NG_DATA:-/data}

# ng_write_args FILE ARG...: append every ARG to FILE, NUL-terminated
# (the internal option file format; any byte except NUL survives, also
# blanks, quotes, newlines and non-ASCII passwords). FILE is mode 0600.
ng_write_args() {
	local file=$1
	shift
	( umask 077 && touch "$file" && chmod 600 "$file" ) || return 1
	[ $# -eq 0 ] && return 0
	printf '%s\0' "$@" >> "$file"
}

# ng_split_options FILE: print the options of FILE, written in the xargs
# quoting of the user option files (/data/<command>-options, the
# IPA_SERVER_INSTALL_OPTS line), NUL-separated. Nothing for an empty file.
ng_split_options() {
	xargs -r -a "$1" printf '%s\0'
}

# ng_append_args ARRAY FORMAT FILE: append the arguments of FILE to the
# array variable ARRAY. FORMAT is "nul" (written by ng_write_args) or
# "xargs" (the quoting of the user option files). A missing FILE adds
# nothing; returns 1 when FILE cannot be parsed (unmatched quote).
ng_append_args() {
	local -n _ng_array=$1
	local format=$2 file=$3 tmp
	local -a part=()
	[ -f "$file" ] || return 0
	case "$format" in
		nul)
			mapfile -d '' -t part < "$file"
			;;
		xargs)
			tmp=$(mktemp) || return 1
			if ! ng_split_options "$file" > "$tmp" ; then
				echo "Cannot parse the options in $file (unmatched quote?)." >&2
				rm -f "$tmp"
				return 1
			fi
			mapfile -d '' -t part < "$tmp"
			rm -f "$tmp"
			;;
		*)
			return 1
			;;
	esac
	_ng_array+=("${part[@]}")
}

# ng_args_have ARRAY OPTION...: true when the array variable ARRAY holds
# one of the OPTIONs, alone, as OPTION=value or, for a short option like
# -p, as -pvalue.
ng_args_have() {
	local -n _ng_given=$1
	local arg option
	shift
	for arg in "${_ng_given[@]}" ; do
		for option in "$@" ; do
			case "$arg" in
				"$option"|"$option"=*)
					return 0
					;;
			esac
			if [ "${#option}" -eq 2 ] && [ "${arg#"$option"}" != "$arg" ] ; then
				return 0
			fi
		done
	done
	return 1
}

# ng_hostname_from_args ARG...: print the value of --hostname X or
# --hostname=X (the last one wins), nothing when there is none.
ng_hostname_from_args() {
	local value='' next=false arg
	for arg in "$@" ; do
		if $next ; then
			value=$arg
			next=false
			continue
		fi
		case "$arg" in
			--hostname)
				next=true
				;;
			--hostname=*)
				value=${arg#--hostname=}
				;;
		esac
	done
	if [ -n "$value" ] ; then
		printf '%s\n' "$value"
	fi
}

# ng_is_secret_option OPTION: true for installer options whose value is a
# secret (passwords and PINs; -p, -a and -w are the short forms of the
# password options of ipa-server-install and ipa-replica-install).
ng_is_secret_option() {
	case "$1" in
		--*password-file|--*pin-file)
			return 1
			;;
		--*password*|--*pin|-p|-a|-w)
			return 0
			;;
	esac
	return 1
}

# ng_mask_args ARG...: print ARG... on one line with every secret value
# replaced by ********, for logs on the /data volume.
ng_mask_args() {
	local -a out=()
	local mask_next=false arg
	for arg in "$@" ; do
		if $mask_next ; then
			out+=('********')
			mask_next=false
			continue
		fi
		case "$arg" in
			--*=*)
				if ng_is_secret_option "${arg%%=*}" ; then
					out+=("${arg%%=*}=********")
				else
					out+=("$arg")
				fi
				;;
			-p?*|-a?*|-w?*)
				out+=("${arg:0:2}********")
				;;
			*)
				if ng_is_secret_option "$arg" ; then
					mask_next=true
				fi
				out+=("$arg")
				;;
		esac
	done
	printf '%s\n' "${out[*]}"
}

# ng_load_password: when PASSWORD_FILE is set, read the password from the
# first line of that file into PASSWORD (a podman or Kubernetes secret
# mounted below /run/secrets keeps the password out of the container
# configuration). Returns 1 when the file cannot be read.
ng_load_password() {
	if [ -z "${PASSWORD_FILE:-}" ] ; then
		return 0
	fi
	if ! [ -r "$PASSWORD_FILE" ] || [ -d "$PASSWORD_FILE" ] ; then
		echo "Invocation error: PASSWORD_FILE [$PASSWORD_FILE] is not a readable file." >&2
		return 1
	fi
	if [ -n "${PASSWORD:-}" ] ; then
		echo "Warning: both PASSWORD and PASSWORD_FILE are set, using PASSWORD_FILE." >&2
	fi
	PASSWORD=
	IFS= read -r PASSWORD < "$PASSWORD_FILE" || [ -n "$PASSWORD" ]
	if [ -z "$PASSWORD" ] ; then
		echo "Invocation error: PASSWORD_FILE [$PASSWORD_FILE] is empty." >&2
		return 1
	fi
	return 0
}

# ng_volume_upgrade FROM TO DIR: run the /data layout migrations
# DIR/ipa-volume-upgrade-FROM-X, X-Y, ... until TO is reached, recording
# every completed step in $NG_DATA/volume-version. Returns 0 when the
# volume has version TO, 13 when a migration script failed and 2 when no
# chain of scripts leads from FROM to TO (a volume of a newer or an
# unrelated image: it is refused before anything on it is changed).
ng_volume_upgrade() {
	local version=$1 target=$2 dir=$3 script next candidate steps=0
	while [ "$version" != "$target" ] ; do
		if [ "$steps" -ge 16 ] ; then
			return 2
		fi
		script=
		if [ -x "$dir/ipa-volume-upgrade-$version-$target" ] ; then
			script="$dir/ipa-volume-upgrade-$version-$target"
		else
			for candidate in "$dir/ipa-volume-upgrade-$version-"* ; do
				if [ -x "$candidate" ] ; then
					script=$candidate
					break
				fi
			done
		fi
		if [ -z "$script" ] ; then
			return 2
		fi
		next=${script##*/ipa-volume-upgrade-"$version"-}
		echo "Migrating $NG_DATA data volume version $version to $next."
		if ! "$script" ; then
			echo "Migration of $NG_DATA volume to version $next failed." >&2
			return 13
		fi
		printf '%s\n' "$next" > "$NG_DATA/volume-version"
		version=$next
		steps=$((steps + 1))
	done
	return 0
}

# ng_link_migration_paths LIST [ROOT]: for every path of LIST (one per
# line, a trailing / marks a directory) that exists on the volume, make
# ROOT/path a symbolic link to $NG_DATA/path, so that ipa-server-upgrade
# finds the files of a Dogtag CA at their standard paths. The image
# creates these links at build time (a --read-only root file system
# cannot get them later); this only repairs an image without them.
# Returns 13 when a link is missing and cannot be created.
ng_link_migration_paths() {
	local list=$1 root=${2:-} entry path link target
	while IFS= read -r entry ; do
		case "$entry" in
			/*) ;;
			*) continue ;;
		esac
		path=${entry%/}
		link=$root$path
		target=$NG_DATA$path
		if [ -L "$link" ] && [ "$(readlink "$link")" = "$target" ] ; then
			continue
		fi
		if ! [ -e "$target" ] && ! [ -L "$target" ] ; then
			continue
		fi
		if [ -e "$link" ] && ! [ -L "$link" ] ; then
			echo "The image has $path, the /data volume has $target: cannot link it." >&2
			return 13
		fi
		if ! { mkdir -p "$(dirname "$link")" && ln -sfn "$target" "$link" ; } 2> /dev/null ; then
			echo "Cannot link $path to $target (read-only root file system?)." >&2
			return 13
		fi
		echo "Linked $path to $target."
	done < "$list"
	return 0
}
