mkdir -p /tmp/victim && touch /tmp/victim/a
rm -rf /tmp/victim
echo "victim exists after: $(test -e /tmp/victim && echo yes || echo no)"
