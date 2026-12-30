# Runs the program Bluetooth as root in place of the Bluetooth service of the image. $1 is the program
# in base64. Without $1, the script opens the port of the simulated radio again.
service=vendor.bluetooth-1-1
if [ -z "$(getprop init.svc.$service)" ]; then
	echo "the image has no service $service" >&2
	exit 1
fi
set -o pipefail

# Android stores 0 when the user turns Bluetooth off, and 2 when the airplane mode does it. It stores a change
# up to 0.2 seconds late, so the script reads the values until they are the same two times.
setting() {
	on= # a value of the last call does not count
	until
		last=$on,$airplane
		airplane=$(settings get global airplane_mode_on)
		on=$(settings get global bluetooth_on)
		[ "$last" = "$on,$airplane" ]
	do
		sleep 0.5
	done
	case $last in
	0,* | 2,1) ;;
	*) on=1 ;;
	esac
}

# flight reports whether the airplane mode started after the last call of setting.
flight() {
	[ "$airplane" != 1 ] && [ "$(settings get global airplane_mode_on)" = 1 ]
}

# Android reports a crash of its Bluetooth when it loses the service that it uses. The sandbox can end at
# each time, so its volume keeps the setting of the user. After the setting 2, Android turns Bluetooth on again
# at the end of the airplane mode. A disable makes it forget this.
off() {
	setting
	if [ "$on" != 2 ]; then
		cmd bluetooth_manager disable
		settings put global bluetooth_on "$on"
		# Android does not store the 2 when the airplane mode starts between these two commands.
		if [ "$on" = 1 ] && flight; then
			settings put global bluetooth_on 2
		fi
	fi
	cmd bluetooth_manager wait-for-state:STATE_OFF
}

# Bluetooth stays off when the airplane mode started in the meantime.
restore() {
	if [ "$on" = 1 ] && ! flight; then
		cmd bluetooth_manager enable
	fi
}

# A signal of the viewer ends only the first shell, so the other shells always start the service again.
# Until then they hold a lock, and the script of the next viewer waits for it. Only root can open the folder.
{
	if [ $# = 0 ]; then
		# The service closes the port when Android starts its Bluetooth one more time.
		if flock -n 9 && [ "$(getprop init.svc.$service)" = running ] &&
			cmd bluetooth_manager wait-for-state:STATE_ON && ! nc -z 127.0.0.1 6211; then
			(
				off
				stop $service
				start $service
				restore
			)
		fi >/dev/null
		exit
	fi
	flock 9
	(
		file=/data/local/gvx-viewer.dex # only root can write to this folder
		echo "$1" | base64 -d >"$file"
		{
			rm "$file"
			off >/dev/null
			stop $service
			{
				CLASSPATH=/proc/self/fd/3 app_process / dev.gfire.gvx.viewer.Bluetooth 4>&1 >&5 | {
					if read -r program; then
						restore
						if read -r _; then # the viewer ends the program
							off
							kill "$program"
							cat
						else
							setting
						fi
					fi
					start $service
					restore
				} >/dev/null
			} 5>&1
		} 3<"$file"
	)
} 9</data/local
