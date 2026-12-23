# Completion of cvecat for fish. Made by "cvecat completion fish"; to install:
#   cvecat completion fish > ~/.config/fish/completions/cvecat.fish

# Prints what can stand at the cursor, as "word<tab>description". cvecat itself
# knows the answer; its last line says what else to offer.
function __cvecat_complete
    # Not on the PATH, as when trying a fresh build as ./cvecat: no error, please.
    command -q cvecat; or return
    # -x expands variables and quotes, but is new in fish 4. -o is the older form.
    set -l words (commandline -xpc 2>/dev/null; or commandline -opc)
    set -l current (commandline -ct)
    # "command" skips functions and aliases of that name, which may print more.
    set -l answer (command cvecat __complete fish $words[2..] "$current" 2>/dev/null)
    or return
    if test (count $answer) -gt 1
        printf '%s\n' $answer[1..-2]
    end
    # In "--sbom=file", only the part behind the "=" is a path.
    set -l flag (string match -r -- '^--[^=]+=' "$current")
    set -l path (string replace -r -- '^--[^=]+=' '' "$current")
    switch "$answer[-1]"
        case ':files'
            printf '%s\n' "$flag"(__fish_complete_path "$path")
        case ':folders'
            printf '%s\n' "$flag"(__fish_complete_directories "$path")
    end
end

# -f: no file names unless the function offers them. -k: keep the order, as risk
# labels and dates have one that is not the alphabet's.
complete -c cvecat -f -k -a '(__cvecat_complete)'
