use std::pin::Pin;
use std::time::Duration;

use futures::stream::StreamExt;
use paho_mqtt::{AsyncClient, AsyncReceiver, ConnectOptions, Message, ServerResponse};
use tracing::{error, info};

use crate::mqtt::mqtt_options::MqttOptions;

pub struct MqttClient {
    conn_opts: ConnectOptions,
    client: AsyncClient,
    pub message_stream: Pin<Box<AsyncReceiver<Option<Message>>>>,
}

impl MqttClient {
    pub fn new(options: MqttOptions) -> Result<Self, anyhow::Error> {
        let mut client: AsyncClient = AsyncClient::new(options.create_opts)?;
        // Get message stream before connecting
        let message_stream = Box::pin(client.get_stream(25));
        Ok(Self { conn_opts: options.conn_opts, client, message_stream })
    }

    pub async fn connect(&mut self) {
        info!(target: "app", "connect - Connecting to the MQTT server with ConnectOptions...");
        while let Err(err) = self.client.connect(self.conn_opts.clone()).await {
            error!(target: "app", "connect - MQTT Connection error, retying in 30 seconds. Error = {:?}", err);
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        info!(target: "app", "connect - MQTT Connection succeeded");
    }

    pub fn is_connected(&self) -> bool {
        self.client.is_connected()
    }

    pub async fn reconnect(&self) -> paho_mqtt::Result<ServerResponse> {
        info!(target: "app", "reconnect - Reconnecting to the MQTT server...");
        self.client.reconnect().await
    }

    pub async fn subscribe(&mut self, topics_list: &[&str]) -> Result<(), paho_mqtt::Error> {
        info!(target: "app", "subscribe - Subscribing to the topics: {:?}", topics_list);

        let topics: Vec<String> = topics_list.iter().map(|s| s.to_string()).collect();
        let qos = vec![0; topics.len()];
        // We subscribe to the topic(s) we want here.
        match self.client.subscribe_many(&topics, &qos).await {
            Ok(response) => {
                // 1. subscribe_many_response() returns Some(codes), meaning the response contains subscription result codes.
                // 2. codes.len() == topics.len() confirms there is one result per requested topic.
                // 3. codes.iter().all(...) confirms every result is 0, 1, or 2. These are the MQTT success codes for granted QoS levels 0, 1, and 2.
                if !response
                    .subscribe_many_response()
                    .is_some_and(|codes| codes.len() == topics.len() && codes.iter().all(|code| (0..=2).contains(code)))
                {
                    return Err(paho_mqtt::Error::General("MQTT broker did not grant all subscriptions"));
                }
                info!(target: "app", "subscribe - Subscription to the topics completed");
                Ok(())
            }
            Err(err) => {
                error!(target: "app", "subscribe - Cannot subscribe to topics. Error = {:?}", err);
                Err(err)
            }
        }
    }

    // 5s is the fallback interval for checking the connection, not a delay before processing messages.
    // If a message or disconnect notification arrives, the function returns immediately
    pub async fn get_next_message(&mut self) -> Option<Option<Message>> {
        loop {
            match tokio::time::timeout(Duration::from_secs(5), self.message_stream.next()).await {
                Ok(message) => return message,
                Err(_) if !self.is_connected() => return Some(None),
                Err(_) => {}
            }
        }
    }

    pub async fn disconnect(&mut self) -> paho_mqtt::Result<ServerResponse> {
        self.client.disconnect(None).await
    }
}
