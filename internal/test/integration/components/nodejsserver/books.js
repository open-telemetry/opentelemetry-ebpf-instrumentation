const express = require("express");

const router = express.Router();

router.get("/:bookId", (req, res, next) => {
  res.json("Book " + req.params.bookId);
});

module.exports = router;
