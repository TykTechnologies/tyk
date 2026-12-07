package apidef

import (
	"bytes"
	"encoding/json"
	"io/ioutil"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/TykTechnologies/tyk/internal/crypto"
	logger "github.com/TykTechnologies/tyk/log"
)

var log = logger.Get()

// The client is built on first use, not at package initialisation: by then the
// configuration is loaded and legacy_tls_defaults is known.
var (
	httpClientOnce sync.Once
	httpClient     *http.Client
)

func notificationClient() *http.Client {
	httpClientOnce.Do(func() { httpClient = initHttpNotificationClient() })
	return httpClient
}

// NotificationsManager handles sending notifications to OAuth endpoints to notify the provider of key changes.
// TODO: Make this more generic
type NotificationsManager struct {
	SharedSecret      string `bson:"shared_secret" json:"shared_secret"`
	OAuthKeyChangeURL string `bson:"oauth_on_keychange_url" json:"oauth_on_keychange_url"`
}

func initHttpNotificationClient() *http.Client {
	var netTransport = crypto.TransportTLSDefaults(&http.Transport{
		Dial: (&net.Dialer{
			Timeout: 5 * time.Second,
		}).Dial,
		TLSHandshakeTimeout: 5 * time.Second,
	})
	return &http.Client{
		Timeout:   time.Second * 10,
		Transport: netTransport,
	}

}

// SendRequest sends the requested package (as a POST) to the defined
func (n NotificationsManager) SendRequest(wait bool, count int, notification interface{}) {
	if n.OAuthKeyChangeURL == "" {
		return
	}

	if wait {
		if count < 3 {
			time.Sleep(10 * time.Second)
		} else {
			log.Error("Too many notification attempts, aborting.")
			return
		}
	}

	var req *http.Request
	var resp *http.Response
	var postBody []byte
	var err error

	postBody, err = json.Marshal(notification)
	if err != nil {
		log.Error("Error Marshaling the notification body:", err)
		return
	}
	responseBody := bytes.NewBuffer(postBody)

	req, err = http.NewRequest("POST", n.OAuthKeyChangeURL, responseBody)
	if err != nil {
		log.Error("Cannot create a new notification request:", err)
		return
	}
	req.Header.Set("User-Agent", "Tyk-Gatewy-Notifications")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tyk-Shared-Secret", n.SharedSecret)

	resp, err = notificationClient().Do(req)
	if err != nil {
		log.Error("Request failed, trying again in 10s. Error was: ", err)
		count++
		n.SendRequest(true, count, notification)
		return
	}
	defer resp.Body.Close()
	_, err = ioutil.ReadAll(resp.Body)
	if err != nil {
		log.Error("Request failed, trying again in 10s. Error was: ", err)
		count++
		n.SendRequest(true, count, notification)
		return
	}

	if resp.StatusCode != 200 {
		log.Error("Request returned non-200 status, trying again in 10s.")
		count++
		n.SendRequest(true, count, notification)
		return
	}
}
