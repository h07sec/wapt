import type { DvwaModuleId } from '../data/dvwaModules';

type BeginnerGuideContent = {
  what: string;
  analogy: string;
  steps: string[];
  terms: string;
};

const guides: Record<DvwaModuleId, BeginnerGuideContent> = {
  sqli: {
    what: 'The website asks its database to find an account. SQL Injection happens when text typed into the form is accidentally treated as part of the database command.',
    analogy: 'Imagine telling a librarian a book title. The librarian should search for that title, not treat your words as new instructions for the whole library.',
    steps: ['Stay on Low security for the first demonstration.', 'Use the Member Sign In form. The demo account is shown beside the form.', 'Submit the normal details once and notice the response.', 'Then change only the username field using the beginner hint below and submit again.', 'Compare the two responses. Ask: did the website treat the text as data, or as part of its database command?'],
    terms: 'SQL = the language an app uses to ask a database for information. Query = a database request. Injection = user input changes the meaning of that request.',
  },
  blind_sqli: {
    what: 'The website does not show database errors or records. It only answers a yes-or-no question, and those answers can still reveal information.',
    analogy: 'Like asking someone yes-or-no questions to guess what is inside a locked box.',
    steps: ['Keep Low security selected.', 'Find the Member ID field.', 'Submit the normal value 1 and note the answer.', 'Use the two true/false examples in the hint panel, one at a time.', 'Compare the answers. The difference is the clue.'],
    terms: 'Blind = the useful data is hidden. Boolean = a condition that is either true or false.',
  },
  nosqli: {
    what: 'The shop searches products using a JSON filter. The weakness appears when the filter accepts special instructions instead of only normal values.',
    analogy: 'A shop worker is asked to show products marked public, but an unusual filter makes the worker show products that should stay hidden.',
    steps: ['Keep Low security selected.', 'Look at the JSON filter box. JSON is a structured way to write data.', 'Click Preset: Public Catalog and press Apply Filter.', 'Notice which products appear.', 'Then use the beginner hint and compare the results.'],
    terms: 'NoSQL = a family of databases that do not use traditional SQL tables. JSON = data written with braces and name/value pairs. Operator = a special filter instruction.',
  },
  xpath: {
    what: 'The app searches an XML document for a product. XPath is the language used to select information inside XML.',
    analogy: 'Like asking a librarian to find a product card by its shelf code. Injection happens when the search text changes the librarian’s instructions.',
    steps: ['Keep Low security selected.', 'Leave the sample SKU in the Part SKU box and click View Spec Sheet.', 'Read the returned product details.', 'Then try the beginner hint and compare what the app returns.'],
    terms: 'XML = a format for storing structured information using tags. XPath = a query language for finding items in XML.',
  },
  ldapi: {
    what: 'The staff directory searches employee records. LDAP is commonly used to look up users and groups. Injection can change the directory search.',
    analogy: 'A receptionist is asked to look up one employee, but the search text changes the request to show more people.',
    steps: ['Keep Low security selected.', 'Use the prefilled employee name and submit the directory search.', 'Notice the normal result.', 'Then follow the beginner hint and compare the returned employees.'],
    terms: 'LDAP = a protocol for looking up directory information, such as employee accounts. Filter = the rule used to find matching entries.',
  },
  ssti: {
    what: 'The app builds a message using a template. Server-Side Template Injection happens when text from a visitor is treated as template instructions.',
    analogy: 'A greeting card should print the words you write. A vulnerable card machine may treat some of your words as commands to calculate or reveal something.',
    steps: ['Keep Low security selected.', 'Look at the greeting template already in the box.', 'Submit it and read the generated greeting.', 'Use the beginner hint to test whether the template engine evaluates your input.'],
    terms: 'Template = a reusable page or message with blanks. Server-side = work performed by the website, not your browser.',
  },
  cmdi: {
    what: 'The diagnostics page checks a network address. Command Injection happens when input is added unsafely to an operating-system command.',
    analogy: 'You ask a helper to check one address, but the helper accidentally follows extra instructions written in the address field.',
    steps: ['Keep Low security selected.', 'Submit the normal sample address first.', 'Read the diagnostic output.', 'Then follow the beginner hint and compare the output. Only use this built-in lab.'],
    terms: 'Command = an instruction given to the operating system. Shell = a program that reads and runs commands.',
  },
  xss_reflected: {
    what: 'The site repeats your search text on the results page. Reflected XSS occurs when the site puts unsafe input into the page as executable browser content.',
    analogy: 'A noticeboard repeats a message you give it. The problem is when it treats the message as board instructions instead of plain words.',
    steps: ['Keep Low security selected.', 'Search for the normal sample name.', 'Look at the result shown in the preview.', 'Then use the beginner hint and compare how the browser handles the text.'],
    terms: 'XSS = Cross-Site Scripting. Reflected = the input comes back in the immediate response. Browser = the app that displays the website.',
  },
  xss_stored: {
    what: 'The social feed saves a post and displays it to visitors later. Stored XSS happens when saved content is treated as active page code.',
    analogy: 'Someone writes a message on a public noticeboard. Every visitor who reads the board may be affected if the board does not handle the message safely.',
    steps: ['Click Sign In as @noah.reed.', 'Publish the normal sample post.', 'Look at the feed preview.', 'Then use the beginner hint and publish the test content in this isolated lab.', 'Refresh or reopen the feed to see why stored content matters.'],
    terms: 'Stored = saved by the website and shown later. Payload = the test input used to demonstrate a security issue.',
  },
  xss_dom: {
    what: 'The browser changes the profile status message using information in the page URL. DOM XSS happens when browser-side code handles that information unsafely.',
    analogy: 'A noticeboard in your browser reads a message from the address bar and accidentally treats it as instructions.',
    steps: ['Keep Low security selected.', 'Read the sample status message in the field and preview.', 'Change the message to ordinary text and watch the preview update.', 'Then use the beginner hint to compare how the browser treats the input.'],
    terms: 'DOM = the browser’s in-memory representation of a web page. Client-side = code running in your browser.',
  },
  csrf: {
    what: 'A logged-in user can change bank account settings. CSRF tricks a logged-in browser into sending an unwanted request.',
    analogy: 'You leave your bank session open, and another page tries to make your browser submit a change you did not mean to make.',
    steps: ['Click Sign In as Claire Bennett.', 'Notice the account settings form and the anti-CSRF token field.', 'Try the normal save action first.', 'Then click Simulate External CSRF Attack (No Token) and compare the response.'],
    terms: 'CSRF = Cross-Site Request Forgery. Token = a random value used to prove that a request came from the expected page.',
  },
  file_upload: {
    what: 'The website lets a user upload a profile picture. File upload flaws happen when the server trusts a file name or file type without checking what the file really contains.',
    analogy: 'A security guard checks a package label but never opens the package to verify what is actually inside.',
    steps: ['Choose a harmless PNG or JPEG image from your device.', 'Click Upload Profile Picture.', 'Find the uploaded file in the list and open it.', 'Next, study the filename and content-type fields. They are test controls for learning how weak checks can be fooled.', 'Use only harmless test files in this local lab.'],
    terms: 'MIME type = the file type label sent by the browser. Extension = the ending of a filename, such as .png. Magic bytes = file content that helps identify its real format.',
  },
  file_inclusion: {
    what: 'CloudVault Help Center loads a document based on the path you enter. Local File Inclusion (LFI) happens when the website lets a visitor make the server read files that were not meant to be public.',
    analogy: 'Imagine a library assistant who should only bring books from the public shelf. A careless assistant also fetches files from the staff-only room when a visitor asks.',
    steps: ['Keep Low security selected for the first demonstration.', 'Click the welcome.md button. This is a normal public document. Read the content that appears below the form.', 'Look at the Document Path box. It tells the app which file to load.', 'Replace welcome.md with /etc/passwd and click Load Document.', 'Read the response. In this training app, the file system is simulated; you are not reading your Raspberry Pi’s real operating-system file.', 'Compare the normal document with the unexpected file. That is the LFI lesson.'],
    terms: 'LFI = Local File Inclusion: the website reads a local file on its own server. Path = the location/name of a file. /etc/passwd = a common Linux account-information file; here it is represented inside the lab’s simulated file system.',
  },
  path_traversal: {
    what: 'The downloader should only return files from its public documents folder. Path Traversal happens when a path is changed to escape that folder.',
    analogy: 'A visitor is allowed to walk around one public room, but finds a way to use a corridor to enter staff-only rooms.',
    steps: ['Keep Low security selected.', 'Click one of the normal document buttons first.', 'Look at the Document Path field and the returned content.', 'Then follow the beginner hint and click Load Document.', 'Compare the returned file with the public document.'],
    terms: 'Traversal = moving outside the folder you were meant to access. ../ means move up one folder level.',
  },
  xxe: {
    what: 'The app reads an XML document. XXE happens when an XML parser follows an external file reference inside the document.',
    analogy: 'A document contains a note saying “go fetch another private document”. A careless reader follows that note automatically.',
    steps: ['Keep Low security selected.', 'Submit the sample XML without changing it.', 'Read the parsed title and author.', 'Then use the beginner hint to see what happens when the XML asks the parser to read a file.'],
    terms: 'XML = structured text with tags. Entity = a named piece of content inside XML. External entity = content the parser is told to fetch from somewhere else.',
  },
  ssrf: {
    what: 'LinkSnap fetches a preview for a URL on behalf of the user. SSRF happens when an attacker makes the server contact a place it should not access.',
    analogy: 'You ask a receptionist to fetch a webpage. The receptionist has access to private rooms that you cannot enter directly, and an unsafe receptionist follows your request into those rooms.',
    steps: ['Keep Low security selected.', 'Submit the normal sample URL and read the preview.', 'Then use the beginner hint and submit the second URL.', 'Compare which internal service the server contacted. These destinations are simulated inside the lab.'],
    terms: 'SSRF = Server-Side Request Forgery. Server-side = a request made by the website’s server, not directly by your browser.',
  },
  idor: {
    what: 'The account page looks up orders or records by an ID. IDOR happens when the server returns another person’s record without checking ownership.',
    analogy: 'A locker room checks the locker number but forgets to check whether the locker belongs to you.',
    steps: ['Click Sign In as Maya Tan.', 'Choose Shop Order Details and submit ORD-5001.', 'Notice the record that belongs to the signed-in demo user.', 'Then follow the beginner hint or change the record ID and compare the response.'],
    terms: 'ID = identifier, such as an order number. IDOR = Insecure Direct Object Reference. Authorization = checking whether this user is allowed to access this record.',
  },
  bac: {
    what: 'The employee portal has actions that should be limited to certain roles. Broken Access Control happens when the server does not properly check who is allowed to do an action.',
    analogy: 'A building has a staff-only door, but the door opens for anyone who tries the handle.',
    steps: ['Click Sign In as Hannah Brooks.', 'Try the normal profile update first.', 'Notice the role field and the executive audit button.', 'Use the beginner challenge to test whether a normal employee can access an action meant for an administrator.'],
    terms: 'Role = the kind of account, such as employee or administrator. Access control = the rules deciding who can view or change something.',
  },
  auth: {
    what: 'The bank has a sign-in and password recovery process. Authentication flaws happen when the app does not safely prove that a person owns an account.',
    analogy: 'A bank should verify your identity before changing your password. Weak checks are like accepting an easy-to-guess answer at the counter.',
    steps: ['Use the demo username and password shown in the lab defaults.', 'Submit the normal sign-in form.', 'Then find the Forgot Password section.', 'Follow the beginner challenge and compare the recovery responses at Low security.'],
    terms: 'Authentication = proving who you are. OTP = one-time password. Recovery = the process used to regain access to an account.',
  },
  session: {
    what: 'A session is how a website remembers that you signed in. Session flaws happen when the session ID can be guessed, changed, or reused unsafely.',
    analogy: 'A cloakroom gives you a ticket for your coat. If someone can guess or choose another person’s ticket, they may claim the wrong coat.',
    steps: ['Use the prefilled demo account and click Start Session.', 'Click Check Active Session and inspect the response.', 'Then enter the sample pre-assigned session ID from the hint and sign in again.', 'Compare the session information.'],
    terms: 'Session = the period of activity after sign-in. Session ID = the value that links your browser to that signed-in session. Cookie = a small value stored by your browser.',
  },
  jwt: {
    what: 'The cloud app uses a JWT to identify a user and their role. JWT security flaws happen when the server trusts token contents without correctly verifying the token.',
    analogy: 'A visitor makes their own VIP badge. A secure guard checks the badge’s official signature; an unsafe guard only reads the printed role.',
    steps: ['Click Sign In as dev_alex to get a normal token.', 'Look at the alg, sub, and role fields. They describe the token method, user, and role.', 'Use the beginner challenge to build the test token.', 'Click Access Admin Vault and read the server response.'],
    terms: 'JWT = JSON Web Token. Claim = a piece of information inside the token. Signature = proof that the token was created by a trusted party.',
  },
  api_security: {
    what: 'The app provides data and actions through API endpoints. API security flaws happen when the server forgets to check what a user is allowed to read or do.',
    analogy: 'An API is like a service counter. Each request is a form asking the worker to fetch data or perform an action.',
    steps: ['Start with the Resource ID field and click Fetch Resource (API1).', 'Read the returned owner and resource details.', 'Then click List Accounts (API3) and compare the information returned.', 'Use the beginner challenge to understand why each record needs an ownership check.'],
    terms: 'API = a way for software to request data or actions from other software. Endpoint = one API address. BOLA = Broken Object Level Authorization.',
  },
  business_logic: {
    what: 'The shop calculates an order total using quantity, coupons, gift cards, and price information. Business logic flaws happen when the app allows a user to bend rules that should be enforced by the shop.',
    analogy: 'A cashier lets a customer write their own price on the receipt instead of checking the shop’s price list.',
    steps: ['Look at the router and its normal catalog price.', 'Place one normal order with the default quantity and no price override.', 'Read the order total.', 'Then use the beginner challenge to change the client price and compare the result.'],
    terms: 'Business logic = the rules that make a service work, such as prices and discounts. Client = your browser. Server = the website computer that should enforce the rules.',
  },
  deserialization: {
    what: 'The shop saves a shopping bag as a token and later reads it back. Deserialization flaws happen when the app trusts saved data that a user has changed.',
    analogy: 'A luggage tag lists what is inside a bag. The shop should not trust a tag that a customer can rewrite to claim special privileges.',
    steps: ['Click Save Current Shopping Bag.', 'Look at the token that appears in the text box.', 'Click Restore Bag from Sync Token to see the normal result.', 'Then follow the beginner challenge to understand what happens when the saved data is changed.'],
    terms: 'Serialize = turn data into a format that can be stored or sent. Deserialize = turn it back into data. Base64 = an encoding format, not encryption.',
  },
  misconfig: {
    what: 'This lab shows settings that are too trusting, such as redirect destinations and which websites may call an API. A security misconfiguration is an unsafe setting.',
    analogy: 'A building guard has a list of approved visitors but lets anyone write their own name onto the list.',
    steps: ['Start with the Social Sign-In redirect field and its normal sample value.', 'Click Follow Login Redirect and read the response.', 'Next, click Check Exposed /hr-debug.json to see why debug files should not be public.', 'Use the beginner challenge to compare unsafe and secure behaviour.'],
    terms: 'Redirect = sending a browser to another address. CORS = browser rules controlling which websites may read API responses. Debug file = information meant for developers, not public visitors.',
  },
};

export default function BeginnerGuide({ moduleId }: { moduleId: DvwaModuleId }) {
  const guide = guides[moduleId];

  return (
    <section className="rounded-lg border-2 border-sky-200 bg-sky-50 p-4 space-y-3 text-sm text-slate-800" aria-labelledby="beginner-guide-title">
      <div>
        <div className="text-xs font-bold uppercase tracking-wide text-sky-800">Start here · Beginner guide</div>
        <h2 id="beginner-guide-title" className="mt-1 text-lg font-bold text-slate-950">Understand it before you test it</h2>
        <p className="mt-1 leading-6">{guide.what}</p>
      </div>
      <div className="rounded-md border border-sky-200 bg-white p-3">
        <div className="font-bold text-slate-900">Think of it like this</div>
        <p className="mt-1 leading-6">{guide.analogy}</p>
      </div>
      <div>
        <h3 className="font-bold text-slate-950">Follow these steps</h3>
        <ol className="mt-2 list-decimal space-y-2 pl-5 leading-6">
          {guide.steps.map((step, index) => <li key={index}>{step}</li>)}
        </ol>
      </div>
      {moduleId === 'file_inclusion' && (
        <div className="rounded-md border border-sky-200 bg-white p-3 space-y-2">
          <div className="font-bold text-slate-900">Example link</div>
          <p>Click this to see the normal welcome document response directly:</p>
          <a
            href="/api/targets/media/docs?file=welcome.md"
            target="_blank"
            rel="noopener noreferrer"
            className="break-all font-mono text-blue-700 underline"
          >
            /api/targets/media/docs?file=welcome.md
          </a>
          <p className="text-xs text-slate-600">This link opens the lab’s document endpoint. The form above is the easier way to change the file path and compare results.</p>
        </div>
      )}
      <div className="rounded-md border border-slate-200 bg-white p-3">
        <div className="font-bold text-slate-900">Words you should know</div>
        <p className="mt-1 leading-6">{guide.terms}</p>
      </div>
      <p className="text-xs leading-5 text-slate-600">Beginner tip: change one thing at a time. Run the normal example first, then the test example, and compare what the server returns. All exercises here are for this isolated training lab.</p>
    </section>
  );
}
