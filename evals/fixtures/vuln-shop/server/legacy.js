const express = require("express");
const stripe = require("stripe")("@@STRIPE_LIVE@@");
const app = express();
app.use(express.json());

app.post("/webhook", async (req, res) => {
  const sig = req.headers["stripe-signature"];
  const event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET);
  if (event.type === "invoice.paid") {
    await addCredits(event.data.object.customer, 100);
  }
  res.sendStatus(200);
});

console.log("booting with stripe key", process.env.STRIPE_SECRET_KEY);
app.listen(3001);
