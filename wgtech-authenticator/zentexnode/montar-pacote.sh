#!/bin/sh
# Monta o pacote para a raiz do site na ZentexNode (tudo numa pasta só).
set -e
SRC="$(cd "$(dirname "$0")/../backend" && pwd)"
OUT="${1:-/tmp/wgauth-zentexnode}"
rm -rf "$OUT" && mkdir -p "$OUT"
cp -r "$SRC/public/." "$OUT/"
cp -r "$SRC/src" "$SRC/migrations" "$SRC/bin" "$OUT/"
mkdir -p "$OUT/config" "$OUT/storage"
cp "$SRC/config/config.example.php" "$OUT/config/"
for d in src migrations bin config storage; do
  printf 'Require all denied\n' > "$OUT/$d/.htaccess"
  printf '<?php http_response_code(404);\n' > "$OUT/$d/index.php"
done
cat > "$OUT/.htaccess" <<'HT'
Options -Indexes
DirectoryIndex index.php
<IfModule mod_rewrite.c>
  RewriteEngine On
  # Pastas privadas: nunca servidas
  RewriteRule ^(src|migrations|bin|config|storage)(/|$) - [F,L]
</IfModule>
<FilesMatch "^(_boot\.php|.*\.sql|.*\.md)$">
  Require all denied
</FilesMatch>
HT
cp "$(dirname "$0")/LEIA-ME.txt" "$OUT/LEIA-ME.txt" 2>/dev/null || true
echo "$OUT"
