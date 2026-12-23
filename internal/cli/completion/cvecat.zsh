#compdef cvecat
# Completion of cvecat for zsh. Made by "cvecat completion zsh"; to install, put
# it in a folder of your $fpath under the name _cvecat, or add this to ~/.zshrc
# after compinit:
#   source <(cvecat completion zsh)

# Offers what can stand at the cursor. cvecat itself knows the answer: a word, a
# tab and a description per line. Its last line says what else to do.
# Note: zsh sets the options for completion functions before it calls them, such
# as extended_glob for the patterns here. "emulate" would undo that.
_cvecat() {
  local -a answer flags values options
  local line word about then tab=$'\t'
  # (Q) takes the quotes off, and (@) keeps an empty word at the cursor.
  answer=("${(@f)$(command cvecat __complete zsh "${(@Q)words[2,CURRENT]}" 2>/dev/null)}")
  then=$answer[-1]
  # Without its last line this was no answer, but an error or an old cvecat.
  [[ $then == :* ]] || return 1
  for line in "${(@)answer[1,-2]}"; do
    word=${line%%$tab*} about=${line#*$tab}
    # _describe splits at the first colon that has no backslash.
    word=${word//:/\\:}
    [[ -n $about ]] && word+=":$about"
    if [[ $line == --[^=]#$tab* ]]; then
      flags+=("$word")
    else
      values+=("$word")
    fi
  done
  [[ $then == :nospace ]] && options=(-S '')
  local found=1
  # -V keeps the order: risk labels have one that is not the alphabet's.
  # The quotes keep the empty string of -S, which stands for "add no space".
  (( $#values )) && _describe -V -t values value values "${(@)options}" && found=0
  (( $#flags )) && _describe -t options flag flags && found=0
  case $then in
    (:files|:folders)
      # In "--sbom=file", only the part behind the "=" is a path.
      [[ $PREFIX == --*=* ]] && compset -P '--[^=]#='
      if [[ $then == :files ]]; then _files; else _files -/; fi && found=0 ;;
  esac
  return found
}

# From $fpath, zsh runs this file as the function itself, on the first Tab.
# Otherwise it was sourced, and the function has to be registered.
if [[ $funcstack[1] == _cvecat ]]; then
  _cvecat "$@"
elif (( $+functions[compdef] )); then
  compdef _cvecat cvecat
else
  print -u2 'cvecat: load this after compinit, as in: autoload -U compinit; compinit'
fi
