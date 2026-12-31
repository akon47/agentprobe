# Checks of the command line itself: no session needed.
$r = AP version
Check 'version answers with one line and exit 0' ($r.Code -eq 0 -and $r.Out.Trim() -match '\d+\.\d+\.\d+') "$($r.Code) $($r.Out)"
