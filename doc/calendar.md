# Calendar

![Calendar](../screenshots/calendar.png)

*Calendar* in the sidebar keeps your appointments, encrypted the way your mail is. The server knows **when** something takes place, so that it can remind you. It cannot read **what** it is: titles, places, guests and descriptions are encrypted on your device.

- **Views:** month, week, day, and a list. Phones start with the list.
- **Several calendars**, each with a name and colour. Untick one in the side bar to hide it.
- **Recurring events:** daily, weekly on chosen days, monthly by date or by weekday ("the last Friday"), yearly, with an end date or a number of times. When you change or delete one, choose *Only this one*, *This and following* or *All*.
- **Time zones:** an event keeps the time zone it was made in, so a weekly call stays at the same hour there when the clocks change.
- **Reminders:** in the open page, and as a browser notification when you have [switched those on](web-client.md#settings). A notification says "Event at 14:00", without the title.
- **Files:** the pencil next to a calendar's name imports and exports `.ics` files. An `.ics` file is not encrypted. [Encrypted backups](backup.md#your-own-backups) include your calendars.
- **Other apps:** the calendar of your computer or phone can use the same calendars through [onyx-bridge](bridge.md#contacts-and-calendars).

## Invitations

Add email addresses under *Guests* and they get an invitation by mail. It works like any other mail you write: end-to-end encrypted to users of your server, encrypted to outside guests whose key is known, and ordinary mail to everyone else. Guests with Gmail, Outlook, Apple or Proton calendars can answer from there.

When you receive an invitation, the message shows it at the top with *Accept*, *Maybe* and *Decline*. Accepting adds the event to your calendar and sends your answer.

![Invitation](../screenshots/invitation.png)

- **Nothing is added by itself.** An invitation is only in your calendar once you answer it, so nobody can fill your calendar with advertising.
- **Answers, changes and cancellations** are applied when you open the message. Until then, your calendar does not know about them.
- They are applied **only if they come from the right person:** a guest can only answer for themselves, and only the organiser can change or cancel. The sender must be verified: signed by the sender's client on your own server, or passing the DMARC check from outside. Otherwise you see a notice and nothing changes.

## How it is encrypted

The design follows [Proton Calendar's security model](https://proton.me/blog/protoncalendar-security-model).

- Each calendar has its **own OpenPGP key**. It is locked with a random passphrase, and the passphrase is encrypted to your key and signed by it. Your client checks that signature each time, so the server cannot slip in a calendar whose key it knows.
- An event is stored in **four parts**:

| Part | Holds | Protection |
|---|---|---|
| Times | start, end, time zone, repetition, version | signed |
| Reminders | how long before the start | signed |
| Details | title, place, description, organiser, guests and their answers | encrypted and signed |
| Notes | busy or free, whether it was cancelled, anything other programs added | encrypted and signed |

- All parts are signed with your key and name the event, its version and the calendar. The server can therefore not change a time, combine parts of different events, or move an event to another calendar unnoticed. Events that fail the check are not shown, and the calendar says how many there are.
- The encrypted parts keep the key separate from the data. This leaves room for sharing calendars later without encrypting everything again.

The server **can** see how many calendars and events you have, when events take place and repeat, when you want to be reminded, and roughly how long the encrypted parts are. It could also withhold or delete events, or show an old version of one.

### Where this differs from Proton

- Proton keeps guests' answers readable on its server so it can apply them there. OnyxMail's server does not learn how many guests there are or who is coming. The price is that an answer shows up when you open the message.
- Invitations between OnyxMail users are encrypted mail, like invitations to anyone else, not a shared copy of the event.

## Not possible yet

Sharing a calendar with others, looking up when somebody is free, and tasks.
