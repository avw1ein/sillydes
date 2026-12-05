# Preface {#ch:preface}

## History {.unnumbered #sec:rd-history}

The first experiments with block expansion, the idea this project is built around, date from the early nineties, when the USA lifted the export embargo on DES and AES did not exist yet. I worked it out on my own at the time; related ideas have been explored by others before and since, and I make no claim to priority. Big Blue (IBM) placed an example implementation of DES into the public domain. I found it on Fidonet. My first program was called Lowkeyed. Lowkeyed used a homebrew DES3 variant based on block expansion. To transport ciphertext in e-mails, I added a translation to low-ASCII. Hence the name Lowkeyed. This translation was common in those days, since e-mail attachments only came later. Then came the General Privacy Guard, GPG. GPG used six layers of DES. I kept developing the project in my head, but didn't make updates for a long time. GPG is nowadays a synonym for GnuPG and not General Privacy Guard. So here comes Odette! Odette is an ode to Tchaikovsky's *Swan Lake*. At least, that's what I was thinking. The name Odette is already quite overloaded. So instead I settled on SillyDES!

## Ethics {.unnumbered #sec:rd-ethics}

Technology does not choose its users. Strong encryption protects people, and it can also shield people who do harm. That tension is why these paragraphs exist.

If the estimates of @part:security hold, opening a SillyDES file of either format without the key costs at least as much as breaking AES-256 when the file was made with a key file of random keys; with a phrase, the phrase sets the limit (@sec:rd-7). That strength comes from the 512-bit key of HMAC-SHA-512 and from giving every block its own instance of the cipher, not from the AES-128 or the DES layers alone; these are estimates, not a review. Strength was the goal from the first version on, and for a long time I was not comfortable publishing a tool like this as a private person. With quantum computers on the horizon and encryption increasingly seen as a matter of human rights, I came to see it differently and decided to finish it and put it out.

\begin{flushright}
Andy van Wezel
\end{flushright}
