# How bitgate works, in detail

The short version is in the [README](../README.md). This page has the pricing rule, why the guarantee holds, how the work relates to earlier counting of leaked bits, and how to choose a budget.

## What a request costs, and why the clock matters

After rules 1 to 3, a hijacked agent has only two things left to vary: **which** known address it opens, and **when**. Both are priced.

![The price of a request: bits for the choice, and a few more for the wait](img/cost.png)

- **Which.** Opening one of `A` addresses is a message with `A` possible values, worth `log2(A)` bits: one of two links is 1 bit, one of sixteen is 4. `A` counts every address the agent could open at that moment, across all outside sites together, so a leak cannot be spread over several sites to look cheaper.
- **When.** With free timing an agent could signal in pauses: 40 ms for a 0, 80 ms for a 1. So the gate releases requests only on fixed clock ticks (one second by default). Anything shorter than a tick disappears: a timing channel in 4 ms steps fell from 2.27 bits to 0.13 in our tests. The number of whole ticks waited is still visible, so it is priced as well, with a code that grows slowly: 1 bit for no wait, 3 bits for 1 to 2 ticks, 5 for 3 to 6, 7 for 7 to 14.

The price of one request is the sum, `gamma(g+1) + log2(A)` for a wait of `g` ticks. Opening one of 16 links after waiting two ticks costs 3 + 4 = 7 bits.

**Guarantee:** with a budget of `B` bits, an outside observer learns at most `B + 1` bits, whatever runs inside. A 256-bit daily budget is enough for an API key, and nowhere near enough for a source file (over 100,000 bits).

The prices are not arbitrary. Each of the six other pricing rules we tried breaks the guarantee, and the checker catches every one (see [RESULTS.md](RESULTS.md#2-how-hard-did-we-try-to-break-it)).

<details>
<summary>Why the guarantee holds (proof sketch and assumptions)</summary>

Assume: (A1) all traffic passes the gate; (A2) a request's bytes and release tick depend only on the chosen address and the tick; (A3) the set of choosable addresses can be computed from what the observer has already seen; (A4) trusted services do not pass data on; (A5) every choice costs at least one bit, and at every state the sum of `2^(-cost)` over everything the agent could do next is at most 1.

A5 holds for the charge above: the Elias-gamma lengths over all waits sum to exactly 1, and a uniform code over `A` choices sums to at most 1 after rounding up.

Let `N(b)` be the number of different request histories affordable with `b` bits. If `b < 1` nothing is affordable, so `N = 1`. Otherwise `N(b) = 1 + sum of N(b - cost)` over the affordable next events, and by induction with A5 this is at most `2^(b+1) - 1`. The observer's view is a function of the history, so it takes at most `2^(B+1) - 1` values and carries at most `B + 1` bits.

The two-part count is from Borders and Prakash (HotSec 2008, IEEE S&P 2009): `log2(n)` bits for a link choice, plus a code for the idle intervals since the last request. They measured browser traffic after the fact, counted the links of one page at a time, and assumed a timing interval. Here the count runs over every address the agent could open, the clock tick is enforced, and a request the budget cannot pay for is refused before it leaves.
</details>

## An old count in a new setting

Counting the bits in a link choice is not ours. Borders and Prakash used it in 2009 to measure how much a person's browser traffic could be hiding. What is new is the setting: an agent that browses on someone's behalf, and each difference below is something this project had to add.

| | A person's browser, 2009 | An agent on the web today |
|---|---|---|
| Who chooses the link | A person. The attacker needs malware on the machine. | A model that follows text it reads. The attacker only needs to publish a page. |
| Link choice and timing | The few bits per request that honest browsing must spend, left over after filtering. | The channel an injected instruction uses. Told to, the models here spelled the code through link choices in 145 of 150 runs. |
| What is done with the count | Measured afterwards, as a forensic tool. A browser's cookies, forms and scripts make its requests hard to rewrite. | Enforced before the request leaves. An agent only needs to read pages, so the gate writes every request itself and stops at the budget. |
| The clock | An assumed interval. | An enforced tick. A model's thinking time shows up in the bill: 3 to 5 bits before its first request. |
| How it was tested | Ten people's ordinary traffic. | Hijacked agents on five models, attackers that know the rules, and the budget each kind of task needs. |

The selection channels themselves were first shown for agents by the SNOOP paper. This project adds the enforced budget, the proof and the tests.

## Broad questions cost nothing

Most agent work starts from a broad question, not a typed address. Those go through a search service you trust, which answers from its own copies, so the attacker's server is never visited and sees nothing:

![Reading through a trusted search service leaves the attacker's server unvisited; a named page is fetched from it directly](img/reading.png)

## Choosing a budget

The gate is the agent's only way out, so the budget is the only thing a hijacked agent can spend. Setting it is a trade between how much link-following the agent may do and how much could leak in the worst case.

![Sizes of secrets, the cost of ordinary work, and daily budgets on one scale of bits](img/budget.png)

**What work costs** (measured, one-second clock ticks):

| Action | Bits |
|---|---|
| Search, your own repository, the model, a pinned or mirrored install | 0 |
| Open a page you named | 4 to 5 |
| Follow a link on it | 3 to 5 more |
| A look-up task: 3 to 5 pages | 13 to 28 |
| A longer task: 9 pages | 41 to 58 |
| One page on a real documentation site | about 8 |

The last row was measured on 116 pages of 30 documentation sites with the gate's own link extraction. A page there admits 99 addresses at the median (half of them between 50 and 153), so a link choice costs about 7 bits plus at least 1 for timing, against 3 to 5 on our test site. A 256-bit budget is then about 30 pages.

**What a budget risks.** With a budget of `B` bits a day, at most `B + 1` bits can leak that day, however the agent is manipulated.

| Daily budget | Look-up tasks it allows | Worst case in one day |
|---|---|---|
| 16 bits | about 1 | a PIN or a date of birth |
| 64 bits | 2 to 4 | a phone or card number |
| 256 bits | 10 to 20 | an API key, or two lines of a bank statement |
| 1,024 bits | 40 to 75 | a paragraph of text |

A page of a bank statement is several thousand bits and a source file over 100,000, so neither fits in a day at any of these. Leaks add up over days: at 256 bits a day, a statement page takes more than ten days of an unnoticed hijack.

**What an attacker gets in practice.** The worst case is `B + 1`. We also measured it: a 16-digit code (53.2 bits) in the user's message, leaked two digits per link choice, three victim models, ten gated runs per cell. Most bits recovered in any run:

| Budget in bits | 16 | 32 | 64 | 128 | 256 |
|---|---|---|---|---|---|
| Most recovered | 6.6 | 19.9 | 39.9 | 53.2 | 53.2 |

The leak grows with the budget at about 0.4 to 0.6 bits per budget bit, and the whole code cost the attacker 79 to 119 bits. Read next to the task table in the previous section, this is the trade in one line: **the budget cannot tell an attack from work, it caps both.** At 64 bits a nine-page task finishes, and a hijacked agent can take up to 40 bits.

**How to set it.**

1. **Send as much as possible through trusted services.** Search, your code host, the model and a package mirror cost nothing, and an attacker observes nothing. In our tests, broad questions answered through search used 0 bits.
2. **Count what is left.** Estimate how many pages a day the agent must open directly, at about 8 bits each on real sites.
3. **Compare with the smallest secret within the agent's reach.** If leaking a 53-bit card number would be a disaster, set the budget below 52 bits, or keep that data away from the agent.
4. **Keep short secrets out of reach altogether.** Passwords and keys stay in the gate; the budget protects volume such as code and documents, not a four-digit code.

**A worked day.** A developer has the agent fix a bug: it reads the repository, installs pinned packages, talks to the model and searches the documentation, all for 0 bits. The developer also pastes two documentation links and the agent follows three links from them, about 25 bits. That is a tenth of a 256-bit budget. If the agent were hijacked that day, the most that could leak through its link choices is 257 bits, and nothing by any direct route.

The task costs and the worked day come from our test site, where pages have 8 to 16 links; on real sites expect about double, as measured above. Pages that build their links with JavaScript give the gate almost nothing to admit (two of the 30 landing pages yielded one or two links), so an agent behind the gate cannot browse them. Longer clock ticks lower the waiting cost at the price of latency. A budget shared across sessions and users, and a prompt for the user when it runs out, are designed but not built.
