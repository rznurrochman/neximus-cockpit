---
customlog:
  - format: combined
    target: /etc/apache2/logs/domlogs/example.com
documentroot: /home/andi/public_html
group: andi
hascgi: 1
homedir: /home/andi
ip: 203.0.113.10
owner: root
phpopenbasedirprotect: 1
phpversion: ea-php81
port: 80
serveradmin: webmaster@example.com
serveralias: mail.example.com www.example.com example.org www.example.org
servername: example.com
usecanonicalname: 'Off'
user: andi
