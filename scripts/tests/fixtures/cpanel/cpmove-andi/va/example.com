sales@example.com: alice@example.org,bob@example.com
pipe@example.com: "|/home/andi/scripts/handler.php"
auto@example.com: "|/usr/local/cpanel/bin/autorespond auto@example.com /home/andi/.autorespond"
info@example.com: info-archive@example.net
*: ":fail: No Such User Here"
