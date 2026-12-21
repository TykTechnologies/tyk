#!/bin/bash
LISTEN_PORT=8080
USE_DASH=""
REDIS_PORT=6379
REDIS_HOST="localhost"
REDIS_PASSWORD=""
SECRET="${TYK_GW_SECRET:-}"
DASHBOARD_URL="http://localhost:3000"

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"

for i in "$@"
do
case $i in
	-l=*|--listenport=*)
    LISTEN_PORT="${i#*=}"
    shift # past argument=value
    ;;
    -a=*|--dashboard=*)
    USE_DASH="${i#*=}"
    DASHBOARD_URL="${i#*=}"
    shift # past argument=value
    ;;
    -r=*|--redishost=*)
    REDIS_HOST="${i#*=}"
    shift # past argument=value
    ;;
    -p=*|--redisport=*)
    REDIS_PORT="${i#*=}"
    shift # past argument=value
    ;;
    -s=*|--redispass=*)
    REDIS_PASSWORD="${i#*=}"
    shift # past argument=value
    ;;
    --secret=*)
    SECRET="${i#*=}"
    shift # past argument=value
    ;;
    --default)
    DEFAULT=YES
    shift # past argument with no value
    ;;
    *)
            # unknown option
    ;;
esac
done

echo "Listen Port  = ${LISTEN_PORT}"
echo "Redis Host   = ${REDIS_HOST}"
echo "Redis Port   = ${REDIS_PORT}"
echo "Redis PW     = ${REDIS_PASSWORD}"

# The Gateway will not start without a secret. Keep the one an earlier run
# wrote, so a re-run doesn't change it; otherwise generate one, unless a
# Dashboard manages this Gateway and so must be given the same value.
PUBLISHED_DEFAULT_SECRET="352d20ee67be67f6340b4c0605b044b7"
if [ -z "$SECRET" ] && [ -f "$DIR/../tyk.conf" ]; then
	EXISTING=$(sed -n 's/^ *"secret": "\([^"]*\)",\{0,1\} *$/\1/p' "$DIR/../tyk.conf" | head -n 1)
	if [ -n "$EXISTING" ] && [ "$EXISTING" != "$PUBLISHED_DEFAULT_SECRET" ]; then
		SECRET="$EXISTING"
		echo "==> Keeping the secret from the existing tyk.conf"
	fi
fi
if [ -z "$SECRET" ]; then
	if [ -n "$USE_DASH" ]; then
		echo "==> Pass --secret=<value> and set the same value in the Dashboard's tyk_api_config.secret" >&2
		exit 1
	fi
	SECRET=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
	if [ -z "$SECRET" ]; then
		echo "==> Could not generate a secret: pass --secret=<value>" >&2
		exit 1
	fi
	echo "==> No secret given: generated one, see \"secret\" in tyk.conf (pass --secret=<value> to choose it; sudo drops TYK_GW_SECRET)"
fi
case $SECRET in
	*\"*|*\\*|*\|*|*\&*|*"
"*)
	echo "==> The secret can't contain \", \\, |, & or a newline" >&2
	exit 1
	;;
	"$PUBLISHED_DEFAULT_SECRET")
	echo "==> The secret can't be the published default value" >&2
	exit 1
	;;
esac

if [ -n "$USE_DASH" ];
	then
	echo "Use Pro  = Yes"
	echo "Dash URL = ${DASHBOARD_URL}"
fi

# Set up the editing file
TEMPLATE_FILE="tyk.self_contained.conf"
if [ -n "$USE_DASH" ];
	then
	echo "==> Setting up with Dashboard"
	TEMPLATE_FILE="tyk.with_dash.conf"
fi

cp $DIR/data/$TEMPLATE_FILE $DIR/tyk.conf

# Update variables
sed -i 's/LISTEN_PORT/'$LISTEN_PORT'/g' $DIR/tyk.conf
sed -i 's/REDIS_HOST/'$REDIS_HOST'/g' $DIR/tyk.conf
sed -i 's/REDIS_PORT/'$REDIS_PORT'/g' $DIR/tyk.conf
sed -i 's/REDIS_PASSWORD/'$REDIS_PASSWORD'/g' $DIR/tyk.conf
sed -i 's|"secret": ""|"secret": "'"$SECRET"'"|' $DIR/tyk.conf
if ! grep -qF "\"secret\": \"$SECRET\"" $DIR/tyk.conf; then
	echo "==> Could not write the secret to tyk.conf" >&2
	exit 1
fi
#sed -i 's#DASHBOARD_URL#'$DASHBOARD_URL'#g' $DIR/tyk.conf
#sed -i 's#TYK_GATEWAY_DOMAIN#'$TYK_GATEWAY_DOMAIN'#g' $DIR/tyk.conf

echo "==> File written to ./tyk.conf"
# Root needs no sudo, and containers often do not have it. The Gateway will
# not start with the packaged tyk.conf, so a failed copy must stop here.
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
	SUDO="sudo"
fi
if ! $SUDO cp "$DIR/tyk.conf" "$DIR/../tyk.conf"; then
	echo "==> Could not copy tyk.conf to $DIR/../tyk.conf" >&2
	exit 1
fi
echo "==> File copied to $DIR/../tyk.conf"