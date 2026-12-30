# Out of Hours advert scheduling

Use Out of Hours to move a repeater's or room server's own periodic local and
flood adverts into a daily UTC window. Existing advert intervals still determine
when each advert first becomes due. If that time falls outside the window, the
firmware defers it to a random time inside the next window so nodes with the
same schedule spread their transmissions.

After every restart, the first periodic advert of each type goes out at its normal
time, even outside the window. Only the ones after it wait. A node forgets a waiting
advert when it restarts, so without this, one that restarts every day or has power only
by day might never send any. It must still stay on for longer than its advert interval.

Forwarding, manually triggered adverts, and the combined branch's amateur
station ID timer keep their own behavior.

## Set a UTC window

Check the node's clock with `time`. The firmware keeps the regular advert
schedule while the clock is unset.

For a window from 22:00 through 04:59 UTC, run the following commands on the
repeater or room server.

```text
set out_of_hours.begin 22
set out_of_hours.end 5
get out_of_hours.begin
get out_of_hours.end
```

The start hour is inclusive and the end hour is exclusive. A start later than
the end crosses midnight. The settings take effect immediately and are saved
across reboots. Set both hours to the same value, such as zero, to return to the
regular advert schedule. Setting either hour manually disables automatic setup.

## Estimate a window from position

Automatic setup uses the node's saved longitude, which may come from GPS
after `gps setloc` on supported builds. It estimates a whole-hour UTC offset
at 15 degrees per hour and converts midnight to 06:00 local time to UTC.
While automatic mode is enabled, `set lat`, `set lon`, and `gps setloc` update
the window and reschedule pending periodic adverts when the window changes.
Use `set out_of_hours.auto_set 1` to enable automatic mode. If the node has no
saved position, it will calculate the window when a valid position is saved.
Windows saved by previous builds with automatic setup already completed stay
fixed until you enable automatic mode again.

Longitude does not determine civil time-zone boundaries or daylight-saving
time. For an exact local window, convert the intended hours to UTC yourself
and adjust them when the local UTC offset changes.

## Upgrading

The window is saved in the versioned `/bbn-ooh.json` file. Builds that used
named `ooh_*` keys in `/prefs.json` can carry those settings forward on the
next save. Re-enter your settings if you ran the older experimental build
that stored them in the binary preferences file.
