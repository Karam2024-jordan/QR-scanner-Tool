const data = {
  url: "https://example.com"
};

fetch("http://localhost:8000/malicious/", {
  method: "POST",
  headers: {
    "Content-Type": "application/json"
  },
  body: JSON.stringify(data) 
})
.then(res => res.json())
.then(responseData => {
  console.log("Result from backend:", responseData);
});
