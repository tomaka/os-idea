// Copyright 2026  Pierre Krieger

//! Shows some of the widgets of the COSMIC desktop environment. Never terminates.

use cosmic::{
    Element,
    iced::{Alignment, Length},
    theme,
    widget::{self, settings},
};

/// What the user has done.
#[derive(Debug, Clone)]
enum Message {
    CountChanged(i32),
    NameChanged(String),
    NotificationsToggled(bool),
    VolumeChanged(u32),
}

/// State of the application.
struct Demo {
    count: i32,
    name: String,
    notifications: bool,
    volume: u32,
}

impl cosmic_redshirt::Application for Demo {
    type Message = Message;

    fn update(&mut self, message: Message) {
        match message {
            Message::CountChanged(count) => self.count = count,
            Message::NameChanged(name) => self.name = name,
            Message::NotificationsToggled(notifications) => self.notifications = notifications,
            Message::VolumeChanged(volume) => self.volume = volume,
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let greeting = if self.name.is_empty() {
            "Hello from COSMIC".to_string()
        } else {
            format!("Hello, {}", self.name)
        };
        let counter = widget::row::with_children(vec![
            widget::button::icon(widget::icon::from_name("list-remove-symbolic"))
                .on_press(Message::CountChanged(self.count.saturating_sub(1)))
                .into(),
            widget::text::body(self.count.to_string()).into(),
            widget::button::icon(widget::icon::from_name("list-add-symbolic"))
                .on_press(Message::CountChanged(self.count.saturating_add(1)))
                .into(),
        ])
        .spacing(8)
        .align_y(Alignment::Center);
        let volume = widget::row::with_children(vec![
            widget::text::body(format!("{} %", self.volume)).into(),
            widget::slider(0..=100, self.volume, Message::VolumeChanged)
                .width(Length::Fixed(250.0))
                .into(),
        ])
        .spacing(16)
        .align_y(Alignment::Center);

        let content = widget::column::with_children(vec![
            widget::text::title1(greeting).into(),
            settings::section()
                .title("Widgets")
                .add(settings::item(
                    "Your name",
                    widget::text_input("Type here", &self.name)
                        .on_input(Message::NameChanged)
                        .width(Length::Fixed(250.0)),
                ))
                .add(settings::item(
                    "Notifications",
                    widget::toggler(self.notifications).on_toggle(Message::NotificationsToggled),
                ))
                .add(settings::item("Volume", volume))
                .add(settings::item("Counter", counter))
                .into(),
            widget::button::suggested("Reset the counter")
                .on_press_maybe((self.count != 0).then_some(Message::CountChanged(0)))
                .into(),
        ])
        .spacing(24)
        .padding(32);

        widget::container(content)
            .width(Length::Fill)
            .height(Length::Fill)
            .class(theme::Container::Background)
            .into()
    }
}

fn main() {
    cosmic_redshirt::run(Demo {
        count: 0,
        name: String::new(),
        notifications: true,
        volume: 40,
    })
}
