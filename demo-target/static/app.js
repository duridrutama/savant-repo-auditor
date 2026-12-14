// TokoKita storefront browser code: cart, banners, small widgets.

(function () {
  "use strict";

  function formatRupiah(amount) {
    return "Rp" + Number(amount).toLocaleString("id-ID");
  }

  // Personalised welcome banner, e.g. /#welcome=NamaKamu from promo emails.
  function renderWelcomeBanner() {
    var banner = document.getElementById("welcome-banner");
    if (!banner) return;
    var match = window.location.hash.match(/welcome=([^&]+)/);
    if (!match) return;
    var name = decodeURIComponent(match[1]);
    banner.innerHTML = "<p>Selamat datang kembali, " + name + "!</p>";
  }

  // Cart kept in localStorage as [{product_id, name, price, quantity}].
  function loadCart() {
    try {
      return JSON.parse(window.localStorage.getItem("tokokita_cart") || "[]");
    } catch (err) {
      return [];
    }
  }

  function saveCart(items) {
    window.localStorage.setItem("tokokita_cart", JSON.stringify(items));
  }

  function renderCart() {
    var container = document.getElementById("cart-items");
    var totalEl = document.getElementById("cart-total");
    if (!container) return;
    var items = loadCart();
    container.textContent = "";
    var total = 0;
    items.forEach(function (item) {
      total += item.price * item.quantity;
      var row = document.createElement("div");
      row.className = "cart-row";
      var label = document.createElement("span");
      label.textContent = item.name + " x " + item.quantity;
      var price = document.createElement("span");
      price.textContent = formatRupiah(item.price * item.quantity);
      row.appendChild(label);
      row.appendChild(price);
      container.appendChild(row);
    });
    if (totalEl) {
      totalEl.textContent = "Total: " + formatRupiah(total);
    }
  }

  function addToCart(product) {
    var items = loadCart();
    var existing = items.find(function (item) {
      return item.product_id === product.id;
    });
    if (existing) {
      existing.quantity += 1;
    } else {
      items.push({
        product_id: product.id,
        name: product.name,
        price: product.price,
        quantity: 1,
      });
    }
    saveCart(items);
    renderCart();
  }

  function bindAddButtons() {
    document.querySelectorAll("[data-add-to-cart]").forEach(function (button) {
      button.addEventListener("click", function () {
        addToCart({
          id: Number(button.dataset.addToCart),
          name: button.dataset.name,
          price: Number(button.dataset.price),
        });
      });
    });
  }

  function bindCheckout() {
    var button = document.getElementById("checkout-button");
    if (!button) return;
    button.addEventListener("click", function () {
      var items = loadCart().map(function (item) {
        return { product_id: item.product_id, quantity: item.quantity };
      });
      fetch("/checkout", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ items: items, shipping_address: "" }),
      })
        .then(function (response) {
          return response.json();
        })
        .then(function (data) {
          if (data.payment_url) {
            window.location.href = data.payment_url;
          }
        })
        .catch(function () {
          window.alert("Checkout gagal, coba lagi.");
        });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    renderWelcomeBanner();
    renderCart();
    bindAddButtons();
    bindCheckout();
  });
})();
