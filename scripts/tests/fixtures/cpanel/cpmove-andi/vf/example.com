# Exim filter
if $header_subject: contains "spam" then save "/dev/null" endif
