# Detection rule: 5 failed logins from one IP within 60 s

- One alert per burst. SSH and HTTP failures count together.
- Empty usernames are ignored (nmap's /sdk POST).

## False positive
A real user who mistypes 3 times, then 3 more 30 s later, triggers it.

## False negative
One guess every 16 s never triggers it (5,400 a day).
Spreading guesses over many IP addresses would also avoid it.