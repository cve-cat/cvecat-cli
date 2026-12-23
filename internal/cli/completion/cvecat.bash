# Completion of cvecat for bash. Made by "cvecat completion bash"; to install,
# add this to ~/.bashrc:
#   source <(cvecat completion bash)
# It does not need the bash-completion package, and works with the bash 3.2 of
# macOS.

# Offers what can stand at the cursor. cvecat itself knows the answer: a word, a
# tab and a description per line. Its last line says what else to do.
_cvecat() {
  local line word then='' tab=$'\t' current="${COMP_WORDS[COMP_CWORD]}"
  COMPREPLY=()
  # Read line by line: an unquoted $(...) would expand a "*" in an answer.
  while IFS= read -r line; do
    then=$line
    case $line in
      *"$tab"*) ;;
      *) continue ;;
    esac
    word=${line%%"$tab"*}
    # Inside quotes the word goes in as it is. Elsewhere ">" would be a redirect.
    case $current in
      [\"\']*) ;;
      *) printf -v word '%q' "$word" ;;
    esac
    COMPREPLY+=("$word")
  done < <(command cvecat __complete bash "${COMP_WORDS[@]:1:COMP_CWORD}" 2>/dev/null)
  # compopt is new in bash 4. Without it, a space too many has to be deleted, and
  # names with spaces are not quoted.
  [ "$current" = "=" ] && current=
  case $then in
    :nospace) compopt -o nospace 2>/dev/null ;;
    :files)
      compopt -o default 2>/dev/null ||
        while IFS= read -r line; do COMPREPLY+=("$line"); done < <(compgen -f -- "$current") ;;
    :folders)
      compopt -o dirnames 2>/dev/null ||
        while IFS= read -r line; do COMPREPLY+=("$line"); done < <(compgen -d -- "$current") ;;
  esac
}

complete -F _cvecat cvecat
