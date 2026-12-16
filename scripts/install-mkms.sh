#!/bin/bash
# Install only a per-user link. The signed CLI stays inside its own app.
set -euo pipefail
unset CDPATH

language=${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}
case "$language" in
    zh*|en*|C|C.*|POSIX) ;;
    *) language=$(/usr/bin/defaults read -g AppleLanguages 2>/dev/null | /usr/bin/awk -F'"' 'NR == 2 {print $2}' || true) ;;
esac
message() {
    case "$language" in
        zh*) printf '%s\n' "$1" ;;
        *)   printf '%s\n' "$2" ;;
    esac
}

usage() {
    message '用法  install-mkms.sh [--uninstall]' 'Usage  install-mkms.sh [--uninstall]'
    message '创建或移除 ~/.local/bin/mkms 链接。' 'Create or remove the ~/.local/bin/mkms link.'
}
if (( $# > 1 )); then usage >&2; exit 2; fi
case "${1-install}" in
    install|uninstall|--uninstall) action=${1-install} ;;
    --help|-h) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac

if [[ ${HOME:-} != /* || ${HOME:-} == / ]]; then
    message '请检查 HOME 目录。' 'Check your HOME directory.' >&2
    exit 1
fi
here=$(cd -P -- "$(/usr/bin/dirname "$0")" && pwd -P)
case "$here" in
    *.app/Contents/Resources) app=${here%/Contents/Resources} ;;
    *) app=/Applications/MacKMS.app ;;  # Also usable from a source checkout.
esac
cli="$app/Contents/Helpers/mkms"
bin="${HOME%/}/.local/bin"
link="$bin/mkms"

# A dangling or foreign symlink still occupies this name. Never follow it.
if [[ -L "$link" ]]; then
    # Keep trailing newlines in a foreign target during command substitution.
    target=$(/usr/bin/readlink -n "$link" && printf .)
    if [[ $target != "$cli." ]]; then
        message "保留指向其他位置的链接 $link" "Keeping the link to another location at $link" >&2
        exit 1
    fi
elif [[ -e "$link" ]]; then
    message "已有同名文件或目录，未修改 $link" "A file or directory already exists at $link. No changes made." >&2
    exit 1
fi

if [[ $action != install ]]; then
    if [[ -L "$link" ]]; then
        /bin/unlink "$link"
        message "已移除 $link" "Removed $link"
    else
        message '当前用户未安装 mkms 链接。' 'No mkms link is installed for this user.'
    fi
    exit 0
fi

if [[ $app == /Volumes/* && -L "$app/../Applications" || $app == */AppTranslocation/* ]]; then
    message '请先将 MacKMS.app 拖入「应用程序」，从那里运行安装脚本。' \
        'Move MacKMS.app to Applications and run the installer from there.' >&2
    exit 1
fi
if [[ ! -f "$cli" || ! -x "$cli" ]]; then
    message "找不到可执行的 $cli" "Missing executable at $cli" >&2
    exit 1
fi
if [[ ! -L "$link" ]]; then
    /bin/mkdir -p "$bin"
    /bin/ln -s "$cli" "$link"
fi
message "已安装 $link" "Installed $link"
if [[ $(command -v mkms || true) != "$link" ]]; then
    message '请在终端执行下行命令。使用 zsh 时也可将它加入 ~/.zshrc。' \
        'Run this line in your terminal. For zsh, you can also add it to ~/.zshrc.'
    printf '%s\n' 'export PATH="$HOME/.local/bin:$PATH"'
fi
