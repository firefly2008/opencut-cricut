# Clean-room-werkwijze (alleen na groen licht van de jurist)

* **Team A (onderzoek)** observeert het gedrag van een eigen, legaal gekochte
  machine. Schrijft een functionele specificatie in eigen woorden: welke
  berichten, welke volgorde, welke antwoorden. Geen code, geen sleutels, geen
  gekopieerde bytes uit Design Space of firmware.
* **Team B (bouw)** schrijft de codec alleen op basis van die specificatie en
  heeft Design Space/firmware nooit ontleed.
* Alles wordt gelogd (wie, wat, wanneer, welke bron), zodat de herkomst van
  elke regel aantoonbaar is.
* Decompileren alleen binnen de grenzen van richtlijn 2009/24 art. 6: nodig
  voor interoperabiliteit, informatie niet anders beschikbaar, beperkt tot de
  noodzakelijke delen, niet doorgeven voor andere doelen.
* Stopt meteen als blijkt dat het protocol alleen werkt met sleutels die
  uit Cricut-software gehaald moeten worden; dan terug naar de jurist.
