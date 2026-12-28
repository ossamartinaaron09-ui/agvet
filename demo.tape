Output assets/demo.gif

Set Shell "sh"
Set FontSize 14
Set Width 1100
Set Height 680
Set PlaybackSpeed 1.0

Env PS1 "$ "

Type "agvet scan testdata/fixtures/clean_repo --strict"
Enter
Sleep 1.5s

Type "agvet scan testdata/fixtures/vulnerable_repo"
Enter
Sleep 2.5s

Type "agvet lock testdata/fixtures/clean_repo --output agents.lock"
Enter
Sleep 1.5s

Type "agvet verify testdata/fixtures/vulnerable_repo --lockfile agents.lock"
Enter
Sleep 2.5s

Hide
Type "rm -f agents.lock"
Enter
Show
