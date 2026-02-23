let code = "console.log('danger')";
let decoded = atob(btoa(code));
eval(decoded);
